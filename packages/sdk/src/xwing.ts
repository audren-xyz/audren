/**
 * Hybrid Post-Quantum X-Wing KEM (`draft-connolly-cfrg-xwing-kem-11`: ML-KEM-768 + X25519 + SHA3-256),
 * Strict 3-Tier Audren Key Hierarchy (`AudrenIdentity` cold `spendSk` -> watch-only `FullViewingKey` -> merchant `IncomingViewingKey`),
 * Cached `XWingScanner`, `55 B` SelfBackup & Rotatable Contact Channels with 88-bit Encrypted `invRef` (`$0` extra rent!),
 * `1,166 B` First-Contact X-Wing Stealth Mails, and Unlinkable Ephemeral DeFi Keys + Dynamic Memos.
 *
 * Matches `crates/audren-stark-core/src/wallet.rs::pq_wallet` and official IETF X-Wing KATs byte-for-byte.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import {
  chacha20Poly1305DecryptDetached,
  chacha20Poly1305EncryptDetached,
  hkdfSha256,
} from "./aead.js";
import { decodeFvk, decodeIvk, encodeFvk, encodeIvk } from "./address.js";
import {
  CHANNEL_MEMO_LEN,
  DEFAULT_PROGRAM_ID,
  DEFI_MEMO_LEN,
  DEFI_REC_LEN,
  FVK_BYTES_LEN,
  INV_REF_LEN,
  IVK_BYTES_LEN,
  KB_P,
  MEMO_FLAG,
  MLKEM768_CT_LEN,
  MLKEM768_EK_LEN,
  SELF_BACKUP_LEN,
  STEALTH_XWING_MAIL_LEN,
  VIEW_TAG_LEN,
  XWING_CT_LEN,
  XWING_LABEL,
  XWING_PK_LEN,
} from "./constants.js";
import { stripUnsafeText } from "./http.js";
import { base58Decode, bytesEqual, bytesToHex, concatBytes, digestFromSeed, sha256Slices, u32le, utf8 } from "./pda.js";
import {
  digestEqual,
  digestFromBytes,
  digestToBytes,
  hashNoteU64,
  hashNullifier,
  hashPk,
  type AssetIdKb,
  type DigestKb,
} from "./poseidon2.js";

export const CH_DIR_INIT_TO_RESP = 0;
export const ZERO_INV_REF = new Uint8Array(INV_REF_LEN);

function isZero32(b: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < 32; i++) acc |= b[i];
  return acc === 0;
}

/** Normalize an optional 11-byte invoice/order reference (UTF-8 string `<= 11 B` or `Uint8Array` `<= 11 B`). */
export function normalizeInvRef(invRef?: Uint8Array | string): Uint8Array {
  const out = new Uint8Array(INV_REF_LEN);
  if (!invRef) return out;
  const raw = typeof invRef === "string" ? utf8(invRef) : invRef;
  if (raw.length > INV_REF_LEN) {
    throw new RangeError(`invRef exceeds ${INV_REF_LEN} bytes (got ${raw.length} B)`);
  }
  out.set(raw, 0);
  return out;
}

/**
 * An 11-byte `invRef` as text to show (`""` if all zero). The payer chose the bytes, so control, zero-width and
 * text-direction characters are left out. Two different references can therefore read the same: compare the bytes, not
 * this text, to tell which invoice was paid.
 */
export function decodeInvRefUtf8(invRef: Uint8Array): string {
  let end = invRef.length;
  while (end > 0 && invRef[end - 1] === 0) end--;
  if (end === 0) return "";
  return stripUnsafeText(new TextDecoder().decode(invRef.subarray(0, end)));
}

/**
 * FIPS 203 §7.2 `EncapsulationKeyCheck` for ML-KEM-768 (`1,184 B`):
 * verifies all 768 packed 12-bit polynomial coefficients in `pkM[0..1152]` are strictly `< 3329`.
 * Note: checks canonical encoding only and does not prove secret-key possession.
 */
export function isValidMlKem768PublicKey(pkM: Uint8Array): boolean {
  if (pkM.length !== MLKEM768_EK_LEN) return false;
  for (let i = 0; i < 1152; i += 3) {
    const x = pkM[i];
    const y = pkM[i + 1];
    const z = pkM[i + 2];
    const a = x | ((y & 0x0f) << 8);
    const b = (y >> 4) | (z << 4);
    if (a >= 3329 || b >= 3329) return false;
  }
  return true;
}

export function xwingCombine(
  ssM: Uint8Array,
  ssX: Uint8Array,
  ctX: Uint8Array,
  pkX: Uint8Array,
): Uint8Array {
  return sha3_256(concatBytes(ssM, ssX, ctX, pkX, XWING_LABEL));
}

// =============================================================================
// 1. Standard IETF draft-connolly-cfrg-xwing-kem-11 Standalone Primitives (KAT-compatible)
// =============================================================================

function expandIetfXwingSeed(seed32: Uint8Array) {
  if (seed32.length !== 32) throw new RangeError("X-Wing seed must be 32 bytes");
  const expanded = shake256(seed32, { dkLen: 96 });
  const { publicKey: pkM, secretKey: dkM } = ml_kem768.keygen(expanded.subarray(0, 64));
  const skX = expanded.subarray(64, 96);
  const pkX = x25519.getPublicKey(skX);
  return { dkM, skX, pkM, pkX };
}

export function xwingDerivePublicKey(seed32: Uint8Array): Uint8Array {
  const { pkM, pkX } = expandIetfXwingSeed(seed32);
  return concatBytes(pkM, pkX);
}

export function xwingEncapsulateDeterministic(
  pk: Uint8Array,
  eseed64: Uint8Array,
): { sharedSecret: Uint8Array; ciphertext: Uint8Array } {
  if (pk.length !== XWING_PK_LEN) throw new RangeError(`Expected ${XWING_PK_LEN} B X-Wing pk`);
  if (eseed64.length !== 64) throw new RangeError("X-Wing eseed must be 64 bytes");
  const pkM = pk.subarray(0, MLKEM768_EK_LEN);
  const pkX = pk.subarray(MLKEM768_EK_LEN, XWING_PK_LEN);
  const { cipherText: ctM, sharedSecret: ssM } = ml_kem768.encapsulate(pkM, eseed64.subarray(0, 32));
  const ekX = eseed64.subarray(32, 64);
  const ctX = x25519.getPublicKey(ekX);
  const ssX = x25519.getSharedSecret(ekX, pkX);
  if (isZero32(ssX)) throw new Error("Low-order X25519 public key rejected");
  return {
    sharedSecret: xwingCombine(ssM, ssX, ctX, pkX),
    ciphertext: concatBytes(ctM, ctX),
  };
}

export function xwingEncapsulate(pk: Uint8Array): { sharedSecret: Uint8Array; ciphertext: Uint8Array } {
  const eseed = crypto.getRandomValues(new Uint8Array(64));
  return xwingEncapsulateDeterministic(pk, eseed);
}

export function xwingDecapsulate(seed32: Uint8Array, ct: Uint8Array): Uint8Array {
  if (ct.length !== XWING_CT_LEN) throw new RangeError(`Expected ${XWING_CT_LEN} B X-Wing ct`);
  const { dkM, skX, pkX } = expandIetfXwingSeed(seed32);
  const ssM = ml_kem768.decapsulate(ct.subarray(0, MLKEM768_CT_LEN), dkM);
  const ctX = ct.subarray(MLKEM768_CT_LEN, XWING_CT_LEN);
  const ssX = x25519.getSharedSecret(skX, ctX);
  return xwingCombine(ssM, ssX, ctX, pkX);
}

// =============================================================================
// 2. Strict 3-Tier Key Hierarchy: `AudrenIdentity` -> `FullViewingKey` -> `IncomingViewingKey`
// =============================================================================

export interface DecryptedNote {
  rho: DigestKb;
  amount: bigint;
  assetId: AssetIdKb;
  cm: DigestKb;
  /** 88-bit encrypted merchant invoice/order reference (`11 B`, all-zero if unused). */
  invRef: Uint8Array;
  /** Set for unlinkable ephemeral DeFi output/refund notes when recovered with cold `spendSk`. */
  ephemSpendSk?: DigestKb;
  /** Set for unlinkable ephemeral DeFi output/refund notes (available to BOTH cold wallet and watch-only `FullViewingKey`!). */
  ephemNk?: DigestKb;
}

export interface AudrenPublicAddress {
  ownerPk: DigestKb;
  xwingPk: Uint8Array; // 1,216 B
}

function deriveXwingPkFromSeeds(kem768Seed64: Uint8Array, x25519Sk32: Uint8Array): Uint8Array {
  const { publicKey: pkM } = ml_kem768.keygen(kem768Seed64);
  const pkX = x25519.getPublicKey(x25519Sk32);
  return concatBytes(pkM, pkX);
}

/** Deterministic DeFi watch-only subkey derived from `selfBackupKey`: `SHA256("AUDR-DEFI-VK|" || selfBackupKey)`. */
export function deriveDefiViewKey(selfBackupKey32: Uint8Array): Uint8Array {
  if (selfBackupKey32.length !== 32) throw new RangeError("selfBackupKey must be 32 bytes");
  return sha256Slices(utf8("AUDR-DEFI-VK|"), selfBackupKey32);
}

/** Reusable Hybrid X-Wing scanner caching the precomputed ML-KEM-768 matrix expansion across batch scans. */
export class XWingScanner {
  readonly ownerPk: DigestKb;
  readonly xwingPk: Uint8Array;
  private readonly dk768: Uint8Array;
  private readonly pk768: Uint8Array;
  private prepared768: ReturnType<typeof ml_kem768.prepare> | null = null;
  private readonly x25519Sk: Uint8Array;

  constructor(ownerPk: DigestKb, xwingPk: Uint8Array, kem768Seed64: Uint8Array, x25519Sk32: Uint8Array) {
    this.ownerPk = ownerPk.slice();
    this.xwingPk = xwingPk.slice();
    const kp = ml_kem768.keygen(kem768Seed64);
    this.dk768 = kp.secretKey;
    this.pk768 = kp.publicKey;
    this.x25519Sk = x25519Sk32.slice();
  }

  private getPrepared768(): ReturnType<typeof ml_kem768.prepare> {
    if (!this.prepared768) {
      this.prepared768 = ml_kem768.prepare(this.pk768);
    }
    return this.prepared768;
  }

  scanMail(
    mail1166: Uint8Array,
    expectedCm?: DigestKb,
  ): { note: DecryptedNote; channel: ContactChannel } | null {
    if (mail1166.length !== STEALTH_XWING_MAIL_LEN || this.xwingPk.length !== XWING_PK_LEN) return null;
    const ctM = mail1166.subarray(0, MLKEM768_CT_LEN);
    const ctX = mail1166.subarray(MLKEM768_CT_LEN, XWING_CT_LEN);
    const pkX = this.xwingPk.subarray(MLKEM768_EK_LEN, XWING_PK_LEN);

    let ssX: Uint8Array;
    try {
      ssX = x25519.getSharedSecret(this.x25519Sk, ctX);
    } catch {
      return null;
    }
    if (isZero32(ssX)) return null;

    const ssM = this.getPrepared768().decapsulate(ctM, this.dk768);
    const ssXwing = xwingCombine(ssM, ssX, ctX, pkX);

    const ctXwing = mail1166.subarray(0, XWING_CT_LEN);
    const note = openXwingMailWithSecret(ssXwing, this.ownerPk, this.xwingPk, mail1166, expectedCm);
    if (!note) return null;

    const channel = ContactChannel.fromXwingSharedSecret(this.ownerPk, ssXwing, ctXwing);
    return { note, channel };
  }
}

/**
 * Capability 1: Merchant Read-Only `IncomingViewingKey` (`audivk1…`, `128 B`).
 * Can decrypt incoming Hybrid X-Wing mails, derive incoming Contact Channels, and read 88-bit `invRef`.
 * CANNOT compute nullifiers (`nk`), CANNOT decrypt change/self-backups, and CANNOT spend!
 */
export class IncomingViewingKey {
  readonly ownerPk: DigestKb;
  readonly kem768Seed: Uint8Array; // 64 B
  readonly x25519Sk: Uint8Array; // 32 B
  readonly xwingPk: Uint8Array; // 1,216 B

  constructor(ownerPk: DigestKb, kem768Seed64: Uint8Array, x25519Sk32: Uint8Array, xwingPk?: Uint8Array) {
    if (kem768Seed64.length !== 64 || x25519Sk32.length !== 32) {
      throw new RangeError("Invalid IncomingViewingKey material lengths");
    }
    this.ownerPk = ownerPk.slice();
    this.kem768Seed = kem768Seed64.slice();
    this.x25519Sk = x25519Sk32.slice();
    this.xwingPk = xwingPk ? xwingPk.slice() : deriveXwingPkFromSeeds(kem768Seed64, x25519Sk32);
  }

  publicAddress(): AudrenPublicAddress {
    return { ownerPk: this.ownerPk.slice(), xwingPk: this.xwingPk.slice() };
  }

  toBytes(): Uint8Array {
    const out = new Uint8Array(IVK_BYTES_LEN);
    out.set(digestToBytes(this.ownerPk), 0);
    out.set(this.kem768Seed, 32);
    out.set(this.x25519Sk, 96);
    return out;
  }

  static fromBytes(bytes128: Uint8Array): IncomingViewingKey {
    if (bytes128.length !== IVK_BYTES_LEN) throw new RangeError(`Expected ${IVK_BYTES_LEN} B IVK`);
    const ownerPk = digestFromBytes(bytes128.subarray(0, 32));
    if (!ownerPk) throw new Error("Non-canonical ownerPk in IncomingViewingKey");
    return new IncomingViewingKey(ownerPk, bytes128.subarray(32, 96), bytes128.subarray(96, 128));
  }

  toBech32(): string {
    return encodeIvk(this.toBytes());
  }

  static fromBech32(s: string): IncomingViewingKey {
    const raw = decodeIvk(s);
    if (!raw) throw new Error("Invalid audivk1 Bech32m IncomingViewingKey");
    return IncomingViewingKey.fromBytes(raw);
  }

  buildXwingScanner(): XWingScanner {
    return new XWingScanner(this.ownerPk, this.xwingPk, this.kem768Seed, this.x25519Sk);
  }

  receiveStealthXwing(
    mail1166: Uint8Array,
    expectedCm?: DigestKb,
  ): { note: DecryptedNote; channel: ContactChannel } | null {
    return this.buildXwingScanner().scanMail(mail1166, expectedCm);
  }
}

/**
 * Capability 2: Watch-Only `FullViewingKey` (`audfvk1…`, `192 B`) — ZERO `spendSk`!
 * Can decrypt ALL incoming X-Wing mails, Contact Channels, `55 B` SelfBackups, AND DeFi swap memos,
 * AND compute nullifiers `nf = H_NF(nk, rho, globalPos)` to tell which notes are spent.
 */
export class FullViewingKey {
  readonly ownerPk: DigestKb;
  readonly nk: DigestKb;
  readonly selfBackupKey: Uint8Array; // 32 B
  readonly ivk: IncomingViewingKey;

  constructor(ownerPk: DigestKb, nk: DigestKb, selfBackupKey32: Uint8Array, ivk: IncomingViewingKey) {
    if (selfBackupKey32.length !== 32) throw new RangeError("selfBackupKey must be 32 bytes");
    this.ownerPk = ownerPk.slice();
    this.nk = nk.slice();
    this.selfBackupKey = selfBackupKey32.slice();
    this.ivk = ivk;
  }

  get xwingPk(): Uint8Array {
    return this.ivk.xwingPk;
  }

  get kem768Seed(): Uint8Array {
    return this.ivk.kem768Seed;
  }

  get x25519Sk(): Uint8Array {
    return this.ivk.x25519Sk;
  }

  defiViewKey(): Uint8Array {
    return deriveDefiViewKey(this.selfBackupKey);
  }

  publicAddress(): AudrenPublicAddress {
    return this.ivk.publicAddress();
  }

  exportIvk(): IncomingViewingKey {
    return new IncomingViewingKey(this.ivk.ownerPk, this.ivk.kem768Seed, this.ivk.x25519Sk, this.ivk.xwingPk);
  }

  toBytes(): Uint8Array {
    const out = new Uint8Array(FVK_BYTES_LEN);
    out.set(digestToBytes(this.ownerPk), 0);
    out.set(digestToBytes(this.nk), 32);
    out.set(this.selfBackupKey, 64);
    out.set(this.ivk.kem768Seed, 96);
    out.set(this.ivk.x25519Sk, 160);
    return out;
  }

  static fromBytes(bytes192: Uint8Array): FullViewingKey {
    if (bytes192.length !== FVK_BYTES_LEN) throw new RangeError(`Expected ${FVK_BYTES_LEN} B FVK`);
    const ownerPk = digestFromBytes(bytes192.subarray(0, 32));
    const nk = digestFromBytes(bytes192.subarray(32, 64));
    if (!ownerPk || !nk) throw new Error("Non-canonical digest in FullViewingKey");
    const ivk = new IncomingViewingKey(ownerPk, bytes192.subarray(96, 160), bytes192.subarray(160, 192));
    return new FullViewingKey(ownerPk, nk, bytes192.subarray(64, 96), ivk);
  }

  toBech32(): string {
    return encodeFvk(this.toBytes());
  }

  static fromBech32(s: string): FullViewingKey {
    const raw = decodeFvk(s);
    if (!raw) throw new Error("Invalid audfvk1 Bech32m FullViewingKey");
    return FullViewingKey.fromBytes(raw);
  }

  computeNullifier(rho: DigestKb, globalPos: number): DigestKb {
    return hashNullifier(this.nk, rho, globalPos);
  }

  computeNullifierBytes(rho: DigestKb, globalPos: number): Uint8Array {
    return digestToBytes(this.computeNullifier(rho, globalPos));
  }

  sealSelfBackupRandom(
    amount: bigint,
    assetId: AssetIdKb,
    invRef?: Uint8Array | string,
  ): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; backup55: Uint8Array } {
    return sealSelfBackupRandom(this.selfBackupKey, this.ownerPk, amount, assetId, invRef);
  }

  sealSelfBackupDeterministic(
    amount: bigint,
    assetId: AssetIdKb,
    nonce12: Uint8Array,
    invRef?: Uint8Array | string,
  ): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; backup55: Uint8Array } {
    return sealSelfBackupDeterministic(this.selfBackupKey, this.ownerPk, amount, assetId, nonce12, invRef);
  }

  openSelfBackup(viewTag3: Uint8Array, backup55: Uint8Array, expectedCm?: DigestKb): DecryptedNote | null {
    return openSelfBackupWithKey(this.selfBackupKey, this.ownerPk, viewTag3, backup55, expectedCm);
  }

  receiveStealthXwing(
    mail1166: Uint8Array,
    expectedCm?: DigestKb,
  ): { note: DecryptedNote; channel: ContactChannel } | null {
    return this.ivk.receiveStealthXwing(mail1166, expectedCm);
  }

  openDefiDynMemoWatchOnly(
    isRefund: boolean,
    viewTag3: Uint8Array,
    memo55: Uint8Array,
    onchainCm: DigestKb,
  ): DecryptedNote | null {
    return openDefiDynMemoWatchOnly(this.defiViewKey(), isRefund, viewTag3, memo55, onchainCm);
  }
}

export class AudrenIdentity {
  readonly spendSk: DigestKb;
  readonly nk: DigestKb;
  readonly ownerPk: DigestKb;
  readonly fvk: FullViewingKey;

  private constructor(spendSk: DigestKb, fvk: FullViewingKey) {
    this.spendSk = spendSk;
    this.nk = fvk.nk;
    this.ownerPk = fvk.ownerPk;
    this.fvk = fvk;
  }

  static fromSeed(masterSeed32: Uint8Array): AudrenIdentity {
    if (masterSeed32.length !== 32) {
      throw new RangeError(`Expected 32-byte master seed, got ${masterSeed32.length}`);
    }
    const spendSk = digestFromSeed("AUDR-SPEND-SK|", masterSeed32);
    const nk = digestFromSeed("AUDR-NULLIFIER-NK|", masterSeed32);
    const ownerPk = hashPk(spendSk, nk);
    const selfBackupKey = sha256Slices(utf8("AUDR-SELF-BK|"), masterSeed32);
    const mA = sha256Slices(utf8("AUDR-XWING-M768-A|"), masterSeed32);
    const mB = sha256Slices(utf8("AUDR-XWING-M768-B|"), masterSeed32);
    const kem768Seed = concatBytes(mA, mB);
    const x25519Sk = sha256Slices(utf8("AUDR-XWING-X25519|"), masterSeed32);
    const xwingPk = deriveXwingPkFromSeeds(kem768Seed, x25519Sk);
    const ivk = new IncomingViewingKey(ownerPk, kem768Seed, x25519Sk, xwingPk);
    const fvk = new FullViewingKey(ownerPk, nk, selfBackupKey, ivk);
    return new AudrenIdentity(spendSk, fvk);
  }

  get kem768Seed(): Uint8Array {
    return this.fvk.ivk.kem768Seed;
  }

  get x25519Sk(): Uint8Array {
    return this.fvk.ivk.x25519Sk;
  }

  get xwingPk(): Uint8Array {
    return this.fvk.ivk.xwingPk;
  }

  get selfBackupKey(): Uint8Array {
    return this.fvk.selfBackupKey;
  }

  defiViewKey(): Uint8Array {
    return this.fvk.defiViewKey();
  }

  publicAddress(): AudrenPublicAddress {
    return this.fvk.publicAddress();
  }

  /** Export watch-only `FullViewingKey` (`audfvk1…`, ZERO `spendSk`!). */
  exportFvk(): FullViewingKey {
    return new FullViewingKey(this.fvk.ownerPk, this.fvk.nk, this.fvk.selfBackupKey, this.fvk.exportIvk());
  }

  /** Export merchant `IncomingViewingKey` (`audivk1…`, ZERO `spendSk`, ZERO `nk`!). */
  exportIvk(): IncomingViewingKey {
    return this.fvk.exportIvk();
  }
}

// =============================================================================
// 3. Seed-Recoverable Rotatable Contact Channels (`55 B` Random-Nonce Memos w/ 88-bit `invRef`!)
// =============================================================================

export class ContactChannel {
  readonly peerOwnerPk: DigestKb;
  rotEpoch: number;
  private chKey: Uint8Array; // 32 B

  constructor(peerOwnerPk: DigestKb, chKey32: Uint8Array, rotEpoch = 0) {
    if (chKey32.length !== 32) throw new RangeError("chKey must be 32 bytes");
    this.peerOwnerPk = peerOwnerPk.slice();
    this.chKey = chKey32.slice();
    this.rotEpoch = rotEpoch >>> 0;
  }

  static fromXwingSharedSecret(
    peerOwnerPk: DigestKb,
    ssXwing32: Uint8Array,
    ctXwing1120: Uint8Array,
  ): ContactChannel {
    const salt = sha256Slices(utf8("AUDR-CH-SALT|"), ctXwing1120);
    const chKey = hkdfSha256(ssXwing32, salt, utf8("AUDREN-CONTACT-CH|"), 32);
    return new ContactChannel(peerOwnerPk, chKey, 0);
  }

  exportChannelKey(): Uint8Array {
    return this.chKey.slice();
  }

  /**
   * One-way symmetric ratchet (`rotEpoch += 1`): the new key is a hash of the old one. Forward-secure in
   * the standard sense — a key that leaks cannot be turned back into earlier keys — and nothing more:
   * every later key follows from a leaked one, so a channel whose key has leaked must be replaced.
   */
  rotate(): void {
    this.chKey = sha256Slices(utf8("AUDR-CH-ROTATE|"), this.chKey, u32le(this.rotEpoch));
    this.rotEpoch = (this.rotEpoch + 1) >>> 0;
  }

  clone(): ContactChannel {
    return new ContactChannel(this.peerOwnerPk, this.chKey, this.rotEpoch);
  }

  /** Compute 24-bit PQ-safe view tag for `(rotEpoch, dir, nonce12)`. */
  viewTagFor(dir: number, nonce12: Uint8Array): Uint8Array {
    return sha256Slices(
      utf8("AUDR-VT-CH|"),
      this.chKey,
      u32le(this.rotEpoch),
      new Uint8Array([dir & 0xff]),
      nonce12,
    ).slice(0, VIEW_TAG_LEN);
  }

  /** Checks the view tags of many memos at this rotation. Same rule as `viewTagFor`, without rebuilding the hash input. */
  viewTagMatcher(dir: number): (viewTag3: Uint8Array, memo55: Uint8Array) => boolean {
    const head = concatBytes(utf8("AUDR-VT-CH|"), this.chKey, u32le(this.rotEpoch), new Uint8Array([dir & 0xff]));
    const input = new Uint8Array(head.length + 12);
    input.set(head);
    return (viewTag3, memo55) => {
      if (viewTag3.length !== VIEW_TAG_LEN || memo55.length !== CHANNEL_MEMO_LEN) return false;
      for (let i = 0; i < 12; i++) input[head.length + i] = memo55[i];
      const tag = sha256(input);
      return tag[0] === viewTag3[0] && tag[1] === viewTag3[1] && tag[2] === viewTag3[2];
    };
  }

  sealPaymentRandom(
    dir: number,
    amount: bigint,
    assetId: AssetIdKb,
    invRef?: Uint8Array | string,
  ): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; memo55: Uint8Array } {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    return this.sealPaymentDeterministic(dir, nonce, amount, assetId, invRef);
  }

  sealPaymentDeterministic(
    dir: number,
    nonce12: Uint8Array,
    amount: bigint,
    assetId: AssetIdKb,
    invRef?: Uint8Array | string,
  ): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; memo55: Uint8Array } {
    if (nonce12.length !== 12) throw new RangeError("Channel nonce must be 12 bytes");
    const inv = normalizeInvRef(invRef);
    const info = concatBytes(utf8("AUDREN-CONTACT-CH-PAY|||"), u32le(this.rotEpoch), new Uint8Array([dir & 0xff]));
    const okm = hkdfSha256(this.chKey, nonce12, info, 64);
    const rho = digestFromSeed("AUDR-CH-RHO|", okm.subarray(0, 32));
    const aeadKey = okm.subarray(32, 64);
    const cm = hashNoteU64(this.peerOwnerPk, rho, amount, assetId);

    const pt = new Uint8Array(27);
    const dv = new DataView(pt.buffer);
    dv.setBigUint64(0, amount, true);
    dv.setUint32(8, assetId[0] >>> 0, true);
    dv.setUint32(12, assetId[1] >>> 0, true);
    pt.set(inv, 16);

    const aad = sha256Slices(
      utf8("AUDR-CH-AAD|"),
      digestToBytes(this.peerOwnerPk),
      u32le(this.rotEpoch),
      new Uint8Array([dir & 0xff]),
      nonce12,
    );
    const { ciphertext, tag } = chacha20Poly1305EncryptDetached(aeadKey, nonce12, aad, pt);
    const memo55 = new Uint8Array(CHANNEL_MEMO_LEN);
    memo55.set(nonce12, 0);
    memo55.set(ciphertext, 12);
    memo55.set(tag, 39);
    const viewTag = this.viewTagFor(dir, nonce12);
    return { rho, cm, viewTag, memo55 };
  }

  openPayment(
    dir: number,
    viewTag3: Uint8Array,
    memo55: Uint8Array,
    expectedCm?: DigestKb,
  ): DecryptedNote | null {
    if (viewTag3.length !== VIEW_TAG_LEN || memo55.length !== CHANNEL_MEMO_LEN) return null;
    const nonce = memo55.subarray(0, 12);
    if (!bytesEqual(this.viewTagFor(dir, nonce), viewTag3)) return null;

    const info = concatBytes(utf8("AUDREN-CONTACT-CH-PAY|||"), u32le(this.rotEpoch), new Uint8Array([dir & 0xff]));
    const okm = hkdfSha256(this.chKey, nonce, info, 64);
    const rho = digestFromSeed("AUDR-CH-RHO|", okm.subarray(0, 32));
    const aeadKey = okm.subarray(32, 64);
    const aad = sha256Slices(
      utf8("AUDR-CH-AAD|"),
      digestToBytes(this.peerOwnerPk),
      u32le(this.rotEpoch),
      new Uint8Array([dir & 0xff]),
      nonce,
    );
    const pt = chacha20Poly1305DecryptDetached(
      aeadKey,
      nonce,
      aad,
      memo55.subarray(12, 39),
      memo55.subarray(39, 55),
    );
    if (!pt) return null;

    const dv = new DataView(pt.buffer, pt.byteOffset, 27);
    const amount = dv.getBigUint64(0, true);
    const a0 = dv.getUint32(8, true);
    const a1 = dv.getUint32(12, true);
    const invRef = pt.slice(16, 27);
    if (a0 >= KB_P || a1 >= KB_P) return null;
    const assetId: AssetIdKb = [a0, a1];
    const cm = hashNoteU64(this.peerOwnerPk, rho, amount, assetId);
    if (expectedCm && !digestEqual(cm, expectedCm)) return null;
    return { rho, amount, assetId, cm, invRef };
  }

  /** Cold-scan across `0..=maxForwardRotations` without mutating `this`. */
  openPaymentAnyEpoch(
    dir: number,
    viewTag3: Uint8Array,
    memo55: Uint8Array,
    maxForwardRotations: number,
    expectedCm?: DigestKb,
  ): { rotEpoch: number; note: DecryptedNote } | null {
    const probe = this.clone();
    for (let step = 0; step <= maxForwardRotations; step++) {
      const note = probe.openPayment(dir, viewTag3, memo55, expectedCm);
      if (note) return { rotEpoch: probe.rotEpoch, note };
      if (step < maxForwardRotations) probe.rotate();
    }
    return null;
  }
}

// =============================================================================
// 4. First-Contact Hybrid X-Wing Stealth Mail (`1,166 B` w/ 88-bit Encrypted `invRef`)
// =============================================================================

function deriveXwingNoteKeys(ssXwing: Uint8Array, pkBytes: Uint8Array, ctBytes: Uint8Array) {
  const pkHash = sha256Slices(pkBytes);
  const salt = sha256Slices(utf8("AUDR-XW-SALT|"), pkHash, ctBytes);
  const okm = hkdfSha256(ssXwing, salt, utf8("AUDREN-XWING|"), 79);
  const rho = digestFromSeed("AUDR-XW-RHO|", okm.subarray(0, 32));
  const aeadKey = okm.subarray(32, 64);
  const nonce = okm.subarray(64, 76);
  const viewTag = okm.subarray(76, 79);
  return { rho, aeadKey, nonce, viewTag };
}

/** Opens a first-contact mail with its KEM shared secret, which both the recipient and the sender can derive. */
function openXwingMailWithSecret(
  ssXwing: Uint8Array,
  recipientOwnerPk: DigestKb,
  recipientXwingPk: Uint8Array,
  mail1166: Uint8Array,
  expectedCm?: DigestKb,
): DecryptedNote | null {
  if (mail1166.length !== STEALTH_XWING_MAIL_LEN) return null;
  const ctXwing = mail1166.subarray(0, XWING_CT_LEN);
  const wireVt = mail1166.subarray(XWING_CT_LEN, XWING_CT_LEN + VIEW_TAG_LEN);
  const { rho, aeadKey, nonce, viewTag } = deriveXwingNoteKeys(ssXwing, recipientXwingPk, ctXwing);
  if (!bytesEqual(wireVt, viewTag)) return null;
  const aad = sha256Slices(utf8("AUDR-XW-AAD|"), digestToBytes(recipientOwnerPk), ctXwing, wireVt);
  const pt = chacha20Poly1305DecryptDetached(
    aeadKey,
    nonce,
    aad,
    mail1166.subarray(XWING_CT_LEN + VIEW_TAG_LEN, XWING_CT_LEN + VIEW_TAG_LEN + 27),
    mail1166.subarray(XWING_CT_LEN + VIEW_TAG_LEN + 27, STEALTH_XWING_MAIL_LEN),
  );
  if (!pt) return null;
  const dv = new DataView(pt.buffer, pt.byteOffset, 27);
  const a0 = dv.getUint32(8, true);
  const a1 = dv.getUint32(12, true);
  if (a0 >= KB_P || a1 >= KB_P) return null;
  const amount = dv.getBigUint64(0, true);
  const assetId: AssetIdKb = [a0, a1];
  const cm = hashNoteU64(recipientOwnerPk, rho, amount, assetId);
  if (expectedCm && !digestEqual(cm, expectedCm)) return null;
  return { rho, amount, assetId, cm, invRef: pt.slice(16, 27) };
}

export function sendStealthXwingDeterministic(
  bobOwnerPk: DigestKb,
  bobXwingPk: Uint8Array,
  amount: bigint,
  assetId: AssetIdKb,
  coins64: Uint8Array,
  invRef?: Uint8Array | string,
): { rho: DigestKb; cm: DigestKb; mail1166: Uint8Array; channel: ContactChannel } {
  const inv = normalizeInvRef(invRef);
  const { sharedSecret: ssXwing, ciphertext: ctXwing } = xwingEncapsulateDeterministic(bobXwingPk, coins64);
  const { rho, aeadKey, nonce, viewTag } = deriveXwingNoteKeys(ssXwing, bobXwingPk, ctXwing);
  const cm = hashNoteU64(bobOwnerPk, rho, amount, assetId);

  const pt = new Uint8Array(27);
  const dv = new DataView(pt.buffer);
  dv.setBigUint64(0, amount, true);
  dv.setUint32(8, assetId[0] >>> 0, true);
  dv.setUint32(12, assetId[1] >>> 0, true);
  pt.set(inv, 16);

  const aad = sha256Slices(utf8("AUDR-XW-AAD|"), digestToBytes(bobOwnerPk), ctXwing, viewTag);
  const { ciphertext, tag } = chacha20Poly1305EncryptDetached(aeadKey, nonce, aad, pt);

  const mail1166 = new Uint8Array(STEALTH_XWING_MAIL_LEN);
  mail1166.set(ctXwing, 0);
  mail1166.set(viewTag, XWING_CT_LEN);
  mail1166.set(ciphertext, XWING_CT_LEN + VIEW_TAG_LEN);
  mail1166.set(tag, XWING_CT_LEN + VIEW_TAG_LEN + 27);

  const channel = ContactChannel.fromXwingSharedSecret(bobOwnerPk, ssXwing, ctXwing);
  return { rho, cm, mail1166, channel };
}

export function sendStealthXwingRandom(
  bobOwnerPk: DigestKb,
  bobXwingPk: Uint8Array,
  amount: bigint,
  assetId: AssetIdKb,
  invRef?: Uint8Array | string,
): { rho: DigestKb; cm: DigestKb; mail1166: Uint8Array; channel: ContactChannel } {
  const coins64 = crypto.getRandomValues(new Uint8Array(64));
  return sendStealthXwingDeterministic(bobOwnerPk, bobXwingPk, amount, assetId, coins64, invRef);
}

export function receiveStealthXwingWithViewKeys(
  ownerPk: DigestKb,
  xwingPk: Uint8Array,
  kem768Seed64: Uint8Array,
  x25519Sk32: Uint8Array,
  mail1166: Uint8Array,
  expectedCm?: DigestKb,
): { note: DecryptedNote; channel: ContactChannel } | null {
  return new XWingScanner(ownerPk, xwingPk, kem768Seed64, x25519Sk32).scanMail(mail1166, expectedCm);
}

export function receiveStealthXwing(
  bob: AudrenIdentity | FullViewingKey | IncomingViewingKey,
  mail1166: Uint8Array,
  expectedCm?: DigestKb,
): { note: DecryptedNote; channel: ContactChannel } | null {
  if (bob instanceof IncomingViewingKey) {
    return bob.receiveStealthXwing(mail1166, expectedCm);
  }
  if (bob instanceof FullViewingKey) {
    return bob.receiveStealthXwing(mail1166, expectedCm);
  }
  return bob.fvk.receiveStealthXwing(mail1166, expectedCm);
}

// =============================================================================
// 5. `55 B` HD SelfBackup (`AUDREN-SELF|`, Watch-Only `FullViewingKey` Compatible!)
// =============================================================================

export function sealSelfBackupDeterministic(
  selfBackupKey32: Uint8Array,
  ownerPk: DigestKb,
  amount: bigint,
  assetId: AssetIdKb,
  nonce12: Uint8Array,
  invRef?: Uint8Array | string,
): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; backup55: Uint8Array } {
  if (selfBackupKey32.length !== 32) throw new RangeError("selfBackupKey must be 32 bytes");
  if (nonce12.length !== 12) throw new RangeError("SelfBackup nonce must be 12 bytes");
  const inv = normalizeInvRef(invRef);
  const okm = hkdfSha256(selfBackupKey32, nonce12, utf8("AUDREN-SELF|"), 67);
  const rho = digestFromSeed("AUDR-SELF-RHO|", okm.subarray(0, 32));
  const aeadKey = okm.subarray(32, 64);
  const viewTag = okm.slice(64, 67);
  const cm = hashNoteU64(ownerPk, rho, amount, assetId);

  const pt = new Uint8Array(27);
  const dv = new DataView(pt.buffer);
  dv.setBigUint64(0, amount, true);
  dv.setUint32(8, assetId[0] >>> 0, true);
  dv.setUint32(12, assetId[1] >>> 0, true);
  pt.set(inv, 16);

  const aad = sha256Slices(utf8("AUDR-SELF-AAD|"), digestToBytes(ownerPk), nonce12, viewTag);
  const { ciphertext, tag } = chacha20Poly1305EncryptDetached(aeadKey, nonce12, aad, pt);
  const backup55 = new Uint8Array(SELF_BACKUP_LEN);
  backup55.set(nonce12, 0);
  backup55.set(ciphertext, 12);
  backup55.set(tag, 39);
  return { rho, cm, viewTag, backup55 };
}

export function sealSelfBackupRandom(
  selfBackupKey32: Uint8Array,
  ownerPk: DigestKb,
  amount: bigint,
  assetId: AssetIdKb,
  invRef?: Uint8Array | string,
): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; backup55: Uint8Array } {
  const nonce12 = crypto.getRandomValues(new Uint8Array(12));
  return sealSelfBackupDeterministic(selfBackupKey32, ownerPk, amount, assetId, nonce12, invRef);
}

export function openSelfBackupWithKey(
  selfBackupKey32: Uint8Array,
  ownerPk: DigestKb,
  viewTag3: Uint8Array,
  backup55: Uint8Array,
  expectedCm?: DigestKb,
): DecryptedNote | null {
  if (selfBackupKey32.length !== 32 || viewTag3.length !== VIEW_TAG_LEN || backup55.length !== SELF_BACKUP_LEN) {
    return null;
  }
  const nonce = backup55.subarray(0, 12);
  const okm = hkdfSha256(selfBackupKey32, nonce, utf8("AUDREN-SELF|"), 67);
  if (!bytesEqual(viewTag3, okm.subarray(64, 67))) return null;
  const rho = digestFromSeed("AUDR-SELF-RHO|", okm.subarray(0, 32));
  const aeadKey = okm.subarray(32, 64);

  const aad = sha256Slices(utf8("AUDR-SELF-AAD|"), digestToBytes(ownerPk), nonce, viewTag3);
  const pt = chacha20Poly1305DecryptDetached(
    aeadKey,
    nonce,
    aad,
    backup55.subarray(12, 39),
    backup55.subarray(39, 55),
  );
  if (!pt) return null;

  const dv = new DataView(pt.buffer, pt.byteOffset, 27);
  const amount = dv.getBigUint64(0, true);
  const a0 = dv.getUint32(8, true);
  const a1 = dv.getUint32(12, true);
  const invRef = pt.slice(16, 27);
  if (a0 >= KB_P || a1 >= KB_P) return null;
  const assetId: AssetIdKb = [a0, a1];
  const cm = hashNoteU64(ownerPk, rho, amount, assetId);
  if (expectedCm && !digestEqual(cm, expectedCm)) return null;
  return { rho, amount, assetId, cm, invRef };
}

// =============================================================================
// 6. Unlinkable Per-Swap Ephemeral DeFi Keys & On-Chain Dynamic Memos (`146 B`)
// =============================================================================

export interface EphemeralDefiBundle {
  defiNonce: Uint8Array; // 12 B
  ephemSk: DigestKb;
  ephemNk: DigestKb;
  ephemPk: DigestKb;
  dstRho: DigestKb;
  refundRho: DigestKb;
  viewTagDst: Uint8Array; // 3 B
  viewTagRef: Uint8Array; // 3 B
  maskDst: Uint8Array; // 16 B
  maskRef: Uint8Array; // 16 B
}

function deriveDefiViewParts(defiViewKey32: Uint8Array, defiNonce12: Uint8Array) {
  if (defiViewKey32.length !== 32) throw new RangeError("defiViewKey must be 32 bytes");
  if (defiNonce12.length !== 12) throw new RangeError("defiNonce must be 12 bytes");
  const okm = hkdfSha256(defiViewKey32, defiNonce12, utf8("AUDREN-DEFI-EPHEM|"), 134);
  return {
    ephemNk: digestFromSeed("AUDR-DEFI-NK|", okm.subarray(0, 32)),
    dstRho: digestFromSeed("AUDR-DEFI-DRHO|", okm.subarray(32, 64)),
    refundRho: digestFromSeed("AUDR-DEFI-RRHO|", okm.subarray(64, 96)),
    maskDst: okm.slice(96, 112),
    maskRef: okm.slice(112, 128),
    viewTagDst: okm.slice(128, 131),
    viewTagRef: okm.slice(131, 134),
  };
}

export function deriveDefiEphemeral(
  spendSk: DigestKb,
  defiViewKey32: Uint8Array,
  defiNonce12: Uint8Array,
): EphemeralDefiBundle {
  if (defiNonce12.length !== 12) throw new RangeError("defiNonce must be 12 bytes");
  const skSeed = sha256Slices(utf8("AUDR-DEFI-SK-SEED|"), digestToBytes(spendSk), defiNonce12);
  const ephemSk = digestFromSeed("AUDR-DEFI-SK|", skSeed);
  const view = deriveDefiViewParts(defiViewKey32, defiNonce12);
  const ephemPk = hashPk(ephemSk, view.ephemNk);
  return {
    defiNonce: defiNonce12.slice(),
    ephemSk,
    ephemNk: view.ephemNk,
    ephemPk,
    dstRho: view.dstRho,
    refundRho: view.refundRho,
    maskDst: view.maskDst,
    maskRef: view.maskRef,
    viewTagDst: view.viewTagDst,
    viewTagRef: view.viewTagRef,
  };
}

export function deriveDefiEphemeralRandom(spendSk: DigestKb, defiViewKey32: Uint8Array): EphemeralDefiBundle {
  return deriveDefiEphemeral(spendSk, defiViewKey32, crypto.getRandomValues(new Uint8Array(12)));
}

/** Serialize `EphemeralDefiBundle` into the canonical `146 B` on-chain `DefiRecBundle`. */
export function encodeDefiRecBundle(b: EphemeralDefiBundle): Uint8Array {
  const out = new Uint8Array(DEFI_REC_LEN);
  out.set(digestToBytes(b.ephemPk), 0);
  out.set(digestToBytes(b.dstRho), 32);
  out.set(digestToBytes(b.refundRho), 64);
  out.set(b.defiNonce, 96);
  out.set(b.viewTagDst, 108);
  out.set(b.viewTagRef, 111);
  out.set(b.maskDst, 114);
  out.set(b.maskRef, 130);
  return out;
}

/** Compute `SHA256("AUDR-DEFI-REC|" || bundle_146)` matching `program/src/defi.rs` byte-for-byte. */
export function hashDefiRecBundle(rec146: Uint8Array): Uint8Array {
  if (rec146.length !== DEFI_REC_LEN) throw new RangeError(`Expected ${DEFI_REC_LEN} B DefiRecBundle`);
  return sha256Slices(utf8("AUDR-DEFI-REC|"), rec146);
}

/** Cold-recover a DeFi swap output (`isRefund=false`) or partial-fill/timeout refund (`isRefund=true`). */
export function openDefiDynMemo(
  spendSk: DigestKb,
  defiViewKey32: Uint8Array,
  isRefund: boolean,
  viewTag3: Uint8Array,
  memo55: Uint8Array,
  expectedCm: DigestKb,
): DecryptedNote | null {
  if (viewTag3.length !== VIEW_TAG_LEN || memo55.length !== DEFI_MEMO_LEN) return null;
  const defiNonce = memo55.subarray(0, 12);
  const b = deriveDefiEphemeral(spendSk, defiViewKey32, defiNonce);
  const expVt = isRefund ? b.viewTagRef : b.viewTagDst;
  const mask = isRefund ? b.maskRef : b.maskDst;
  const rho = isRefund ? b.refundRho : b.dstRho;
  if (!bytesEqual(viewTag3, expVt)) return null;

  const pt = new Uint8Array(16);
  for (let i = 0; i < 16; i++) pt[i] = memo55[12 + i] ^ mask[i];
  const dv = new DataView(pt.buffer);
  const amount = dv.getBigUint64(0, true);
  const a0 = dv.getUint32(8, true);
  const a1 = dv.getUint32(12, true);
  if (a0 >= KB_P || a1 >= KB_P) return null;
  const assetId: AssetIdKb = [a0, a1];
  const cm = hashNoteU64(b.ephemPk, rho, amount, assetId);
  if (!digestEqual(cm, expectedCm)) return null;
  return {
    rho,
    amount,
    assetId,
    cm,
    invRef: new Uint8Array(INV_REF_LEN),
    ephemSpendSk: b.ephemSk,
    ephemNk: b.ephemNk,
  };
}

/** Watch-only recovery of a DeFi swap output/refund using ONLY `defiViewKey` (`FullViewingKey`, zero `spendSk`!). */
export function openDefiDynMemoWatchOnly(
  defiViewKey32: Uint8Array,
  isRefund: boolean,
  viewTag3: Uint8Array,
  memo55: Uint8Array,
  onchainCm: DigestKb,
): DecryptedNote | null {
  if (viewTag3.length !== VIEW_TAG_LEN || memo55.length !== DEFI_MEMO_LEN) return null;
  for (let i = 28; i < DEFI_MEMO_LEN; i++) {
    if (memo55[i] !== 0) return null;
  }
  const defiNonce = memo55.subarray(0, 12);
  const view = deriveDefiViewParts(defiViewKey32, defiNonce);
  const expVt = isRefund ? view.viewTagRef : view.viewTagDst;
  const mask = isRefund ? view.maskRef : view.maskDst;
  const rho = isRefund ? view.refundRho : view.dstRho;
  if (!bytesEqual(viewTag3, expVt)) return null;

  const pt = new Uint8Array(16);
  for (let i = 0; i < 16; i++) pt[i] = memo55[12 + i] ^ mask[i];
  const dv = new DataView(pt.buffer);
  const amount = dv.getBigUint64(0, true);
  const a0 = dv.getUint32(8, true);
  const a1 = dv.getUint32(12, true);
  if (a0 >= KB_P || a1 >= KB_P) return null;
  return {
    rho,
    amount,
    assetId: [a0, a1],
    cm: onchainCm.slice(),
    invRef: new Uint8Array(INV_REF_LEN),
    ephemNk: view.ephemNk,
  };
}

export interface OutgoingContactChannelScope {
  /** Canonical Solana cluster identifier (e.g. `"mainnet-beta"`, `"devnet"`, `"localnet"`). Required so shared seeds never reuse X-Wing `(key, nonce)` across clusters! */
  cluster: string;
  /** Audren program ID (Base58 or 32 bytes; defaults to canonical `DEFAULT_PROGRAM_ID`). */
  programId?: string | Uint8Array;
  /** Pool epoch (defaults to `0`). */
  epoch?: number;
}

function encodeChannelScopeParts(scope: OutgoingContactChannelScope): {
  pidBytes: Uint8Array;
  clLenBuf: Uint8Array;
  clBytes: Uint8Array;
  epBuf: Uint8Array;
} {
  if (!scope || typeof scope.cluster !== "string" || scope.cluster.trim().length === 0) {
    throw new RangeError('scope.cluster must be a non-empty string (e.g. "mainnet-beta" or "devnet")');
  }
  const clBytes = utf8(scope.cluster.trim());
  if (clBytes.length > 0xffff) throw new RangeError("scope.cluster is too long");
  const epoch = scope.epoch ?? 0;
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffff_ffff) {
    throw new RangeError("scope.epoch must be a uint32 >= 0");
  }
  const pidBytes =
    scope.programId === undefined
      ? base58Decode(DEFAULT_PROGRAM_ID)
      : typeof scope.programId === "string"
        ? base58Decode(scope.programId)
        : scope.programId;
  if (pidBytes.length !== 32) throw new RangeError("scope.programId must be 32 bytes");
  const clLenBuf = new Uint8Array(2);
  new DataView(clLenBuf.buffer).setUint16(0, clBytes.length, true);
  return { pidBytes, clLenBuf, clBytes, epBuf: u32le(epoch) };
}

/**
 * Deterministically derive a fresh 64-byte X-Wing encapsulation seed for outgoing Contact Channel recovery
 * (`channelIndex = 0, 1, ...`), strictly scoped to `(programId, cluster, epoch)` so that a
 * ChaCha20-Poly1305 `(key, nonce)` is never reused on another cluster or in another epoch.
 */
export function deriveDeterministicContactChannelCoins(
  senderSeed32: Uint8Array,
  recipientOwnerPk32: Uint8Array,
  recipientXwingPk: Uint8Array,
  channelIndex: number,
  scope: OutgoingContactChannelScope,
): Uint8Array {
  const ep = u32le(channelIndex);
  const { pidBytes, clLenBuf, clBytes, epBuf } = encodeChannelScopeParts(scope);
  const half = (domain: string): Uint8Array =>
    sha256Slices(utf8(domain), pidBytes, clLenBuf, clBytes, epBuf, senderSeed32, recipientOwnerPk32, recipientXwingPk, ep);
  return concatBytes(half("AUDR-CHAN-COINS0-V2|"), half("AUDR-CHAN-COINS1-V2|"));
}

/**
 * A payment found on a contact channel. Both sides hold the channel's key, and the note belongs to the recipient either
 * way, so the recipient can deposit one that looks like the sender's.
 */
export interface ContactChannelRepeatPayment {
  globalPos: number;
  rotEpoch: number;
  note: DecryptedNote;
  /** Always `"either_side"`: label the entry accordingly, and do not present it as proof that the sender paid. */
  createdBy: "either_side";
}

export interface RecoveredOutgoingContactChannel {
  channelIndex: number;
  /** The channel at `nextRotEpoch`, ready for the next payment. */
  channel: ContactChannel;
  /** The channel as its first message set it up, before any rotation. */
  baseChannel: ContactChannel;
  firstContactGlobalPos: number;
  /**
   * Decrypted first-contact X-Wing payment note (verified against `ledger.leaves[firstContactGlobalPos]`), enabling seed-only `audtx1…` receipt export for outgoing first contacts too!
   * The recipient can replace its amount only by landing a copy while the sender's own transaction is still in flight.
   */
  firstContactNote: DecryptedNote;
  /**
   * Payments on this channel after the first, in ledger order. They are on chain and belong to the recipient, but EITHER
   * side of the channel can have created them: a recipient can make entries here for payments the sender never made. What
   * the sender paid is what the sender's own spends show.
   */
  repeatPayments: ContactChannelRepeatPayment[];
  nextRotEpoch: number;
  /**
   * Whether the recipient's default scan finds a payment made on `channel`. When `false`, pay with a new first contact:
   * the channel is past `MAX_CHANNEL_ROTATIONS`, or more than `DEFAULT_CHANNEL_ROTATION_GAP` rotations in a row were
   * skipped on it, and the recipient sees nothing that comes after such a gap.
   */
  recipientCanFollow: boolean;
  /**
   * `false` when the search stopped at `maxChannelChecks`, so later payments can be missing from `repeatPayments`, here
   * or in `earlierChannels`. The channel can still be used for the next payment.
   */
  complete: boolean;
  /**
   * The channels this sender opened to the recipient before this one, newest first, each with its own payments. Do not
   * pay on them. A list of everything sent to the recipient needs them.
   */
  earlierChannels: Omit<RecoveredOutgoingContactChannel, "earlierChannels">[];
}

/**
 * Most rotations past its first message that a contact channel is searched for, as in the Rust client. The sender picks
 * the rotation of every payment, so without a ceiling one sender decides how much work each scan of the recipient does.
 * Recipients do not look further: once `channel.rotEpoch` is above it, pay with a new first contact.
 */
export const MAX_CHANNEL_ROTATIONS = 1_024;

/**
 * How many rotations past the last payment it found a recipient's scan looks, unless it is told otherwise
 * (`maxChannelRotations`). A sender must not skip more than that on a channel.
 */
export const DEFAULT_CHANNEL_ROTATION_GAP = 64;

/** Whether a recipient who scans with the defaults gets from payment to payment on `used`, and then on to `next`. */
function defaultScanReaches(used: Iterable<number>, next: number): boolean {
  let last = 0;
  for (const rotEpoch of [...used, next].sort((a, b) => a - b)) {
    if (rotEpoch > Math.min(last + DEFAULT_CHANNEL_ROTATION_GAP, MAX_CHANNEL_ROTATIONS)) return false;
    last = rotEpoch;
  }
  return true;
}

/**
 * Most repeat-payment checks one recovery scan runs (one check: one memo, one channel, one rotation). About as long as a
 * few seconds of work on a laptop. Anyone who knows an address can open channels to it, and the checks grow with every one.
 */
export const DEFAULT_MAX_CHANNEL_CHECKS = 1 << 23;

/**
 * How many first contacts one sender can make with one recipient (per program, cluster and epoch).
 * Sending picks its index from this range and recovery looks at every index in it: indices are skipped
 * whenever a first contact did not land, so a run of missing ones never means that no later one exists.
 */
export const CONTACT_CHANNEL_INDICES = 64;

/**
 * Finds every mail that starts with a given X-Wing ciphertext, in ledger order. The mails are indexed once: anyone can
 * add mails to the pool, and both callers look up 64 ciphertexts.
 */
function mailsByCiphertext<M extends { mail: Uint8Array }>(mails: readonly M[]): (ct: Uint8Array) => M[] {
  const byPrefix = new Map<string, M[]>();
  const prefix = (bytes: Uint8Array): string => bytesToHex(bytes.subarray(0, 16));
  for (const m of mails) {
    if (m.mail.length < XWING_CT_LEN) continue;
    const key = prefix(m.mail);
    const same = byPrefix.get(key);
    if (same) same.push(m);
    else byPrefix.set(key, [m]);
  }
  return (ct) => (byPrefix.get(prefix(ct)) ?? []).filter((m) => bytesEqual(m.mail.subarray(0, XWING_CT_LEN), ct));
}

/**
 * Recover an outgoing seed-derived Contact Channel to a recipient purely from
 * `(senderSeed32, recipientOwnerPk, recipientXwingPk, scope)` and an on-chain `AudrenLedgerState`
 * (ZERO localStorage, ZERO public sender-recipient linkage!).
 *
 * Goes through the channel indices from the highest to the lowest. For each one it looks at EVERY mail that carries
 * the index's X-Wing ciphertext, in ledger order, and takes the first that decrypts to a note whose commitment is the
 * leaf the mail points at. A ciphertext is public before it lands and a deposit can carry any mail bytes, so somebody
 * may have placed a copy ahead of the real one; a copy next to another note does not open, and says nothing. An index
 * with no mail that opens has no channel the recipient could know. The highest index that has one is the channel to pay
 * on, and the lower ones are its `earlierChannels`.
 *
 * Then, newest channel first, scans the `55 B` repeat `CompactMemoPage` payments from the base channel epoch (never skipping out-of-order
 * lower-epoch memos!) to `maxRotations` (default 128) past the last one found, and returns the channel fast-forwarded to
 * `nextRotEpoch`. Pay on it only when `recipientCanFollow` is true, else with a new first contact. The search looks
 * further than the recipient's own default, so that a rotation that was used is not used again. It still misses a payment
 * made after more than `maxRotations` skipped rotations, also when it is `complete`. The recipient can make entries here
 * too, so one call runs at most `maxChannelChecks` checks over all channels; `complete` says whether that was enough.
 */
export function recoverOutgoingContactChannel(
  senderSeed32: Uint8Array,
  recipientOwnerPk: DigestKb,
  recipientXwingPk: Uint8Array,
  ledger: {
    epoch?: number;
    leaves: readonly DigestKb[];
    mails: ReadonlyArray<{ globalPos: number; mail: Uint8Array }>;
    memos: ReadonlyArray<{ globalPos: number; flags: number; viewTag: Uint8Array; payload: Uint8Array }>;
  },
  opts: {
    cluster: string;
    programId?: string | Uint8Array;
    epoch?: number;
    maxRotations?: number;
    /** Defaults to `DEFAULT_MAX_CHANNEL_CHECKS`; `Infinity` never stops early. */
    maxChannelChecks?: number;
    /** Leaves `earlierChannels` empty. That is all the next payment needs, and it saves the work of scanning them. */
    newestOnly?: boolean;
  },
): RecoveredOutgoingContactChannel | null {
  if (senderSeed32.length !== 32) throw new RangeError("senderSeed must be exactly 32 bytes");
  if (recipientXwingPk.length !== XWING_PK_LEN) throw new RangeError(`Expected ${XWING_PK_LEN}-byte X-Wing public key`);
  const scope: OutgoingContactChannelScope = {
    cluster: opts.cluster,
    programId: opts.programId,
    epoch: opts.epoch ?? ledger.epoch ?? 0,
  };
  encodeChannelScopeParts(scope);
  const maxRot = Math.max(1, opts.maxRotations ?? 128);
  const ownerBytes = digestToBytes(recipientOwnerPk);

  const mailsWith = mailsByCiphertext(ledger.mails);
  // Every CONTACT_CH memo is checked from `baseChannel` (rotEpoch = 0) so out-of-order lower-epoch memos are never missed!
  const candidates = ledger.memos.filter((m) => m.flags === MEMO_FLAG.CONTACT_CH && m.globalPos < ledger.leaves.length);
  let checksLeft = opts.maxChannelChecks ?? DEFAULT_MAX_CHANNEL_CHECKS;
  const channels: RecoveredOutgoingContactChannel["earlierChannels"] = [];
  for (let channelIndex = CONTACT_CHANNEL_INDICES - 1; channelIndex >= 0; channelIndex--) {
    const coins64 = deriveDeterministicContactChannelCoins(senderSeed32, ownerBytes, recipientXwingPk, channelIndex, scope);
    const { sharedSecret: ssXwing, ciphertext: ctXwing } = xwingEncapsulateDeterministic(recipientXwingPk, coins64);
    const openFirstContact = (m: { globalPos: number; mail: Uint8Array }): DecryptedNote | null =>
      m.globalPos < ledger.leaves.length
        ? openXwingMailWithSecret(ssXwing, recipientOwnerPk, recipientXwingPk, m.mail, ledger.leaves[m.globalPos])
        : null;
    let firstContact: { globalPos: number; note: DecryptedNote } | null = null;
    for (const m of mailsWith(ctXwing)) {
      const note = openFirstContact(m);
      if (note) {
        firstContact = { globalPos: m.globalPos, note };
        break;
      }
    }
    if (!firstContact) continue;
    const baseChannel = ContactChannel.fromXwingSharedSecret(recipientOwnerPk, ssXwing, ctXwing);

    const repeats = new Map<number, { rotEpoch: number; note: DecryptedNote }>();
    const probe = baseChannel.clone();
    let complete = true;
    let maxUsedEpoch = -1;
    for (let rot = 0; rot <= Math.max(0, maxUsedEpoch) + maxRot; rot++) {
      const left = candidates.length - repeats.size;
      if (left === 0) break;
      if (left > checksLeft) {
        complete = false;
        break;
      }
      checksLeft -= left;
      if (rot > 0) probe.rotate();
      const tagMatches = probe.viewTagMatcher(CH_DIR_INIT_TO_RESP);
      candidates.forEach((m, i) => {
        if (repeats.has(i) || !tagMatches(m.viewTag, m.payload)) return;
        const note = probe.openPayment(CH_DIR_INIT_TO_RESP, m.viewTag, m.payload, ledger.leaves[m.globalPos]);
        if (!note) return;
        repeats.set(i, { rotEpoch: rot, note });
        maxUsedEpoch = rot;
      });
    }
    const repeatPayments = [...repeats]
      .sort(([a], [b]) => a - b)
      .map(([i, r]) => ({ globalPos: candidates[i].globalPos, ...r, createdBy: "either_side" as const }));
    const readyChannel = baseChannel.clone();
    const targetRot = maxUsedEpoch >= 0 ? maxUsedEpoch + 1 : 0;
    while (readyChannel.rotEpoch < targetRot) readyChannel.rotate();
    channels.push({
      channelIndex,
      channel: readyChannel,
      baseChannel,
      firstContactGlobalPos: firstContact.globalPos,
      firstContactNote: firstContact.note,
      repeatPayments,
      nextRotEpoch: readyChannel.rotEpoch,
      recipientCanFollow: defaultScanReaches(repeatPayments.map((p) => p.rotEpoch), readyChannel.rotEpoch),
      complete,
    });
    if (opts.newestOnly) break;
  }
  const [newest, ...earlierChannels] = channels;
  return newest ? { ...newest, complete: channels.every((c) => c.complete), earlierChannels } : null;
}

/**
 * Send a seed-recoverable first-contact Hybrid X-Wing stealth mail (`1,166 B`), strictly scoped to
 * `(programId, cluster, epoch)`.
 *
 * Nonce-reuse hygiene: callers MUST pass a fresh verified `ledger` AND persist `channelIndex + 1` in
 * durable local state BEFORE broadcasting, then pass it back as `minChannelIndex`, so an in-flight,
 * timed-out or hidden transaction can never lead to `(aeadKey, nonce)` being reused with a different
 * plaintext. The floor is per (sender seed, recipient, program, cluster, epoch): keep one per recipient.
 * Without a floor, two sends to one recipient built before the first is visible on chain pick the same index.
 */
export function sendStealthXwingSeedRecoverable(
  senderSeed32: Uint8Array,
  recipientOwnerPk: DigestKb,
  recipientXwingPk: Uint8Array,
  amount: bigint,
  assetId: AssetIdKb,
  ledger: { epoch?: number; mails: ReadonlyArray<{ mail: Uint8Array }> },
  opts: {
    cluster: string;
    programId?: string | Uint8Array;
    epoch?: number;
    invRef?: Uint8Array | string;
    channelIndex?: number;
    /**
     * One past the highest channel index this sender has ever used, from the sender's own durable
     * record. While `PoolConfig` authenticates covered ciphertext prefixes via rolling SHA-256,
     * mutable active pages, uncovered records, and unanchored or stale ledger sources can still omit
     * an in-flight or recent first contact; with this floor a hidden or pending mail can never cause
     * an index (and its key and nonce) to be reused.
     */
    minChannelIndex?: number;
  },
): { rho: DigestKb; cm: DigestKb; mail1166: Uint8Array; channel: ContactChannel; channelIndex: number } {
  if (senderSeed32.length !== 32) throw new RangeError("senderSeed must be exactly 32 bytes");
  if (recipientXwingPk.length !== XWING_PK_LEN) throw new RangeError(`Expected ${XWING_PK_LEN}-byte X-Wing public key`);
  const scope: OutgoingContactChannelScope = {
    cluster: opts.cluster,
    programId: opts.programId,
    epoch: opts.epoch ?? ledger.epoch ?? 0,
  };
  encodeChannelScopeParts(scope);
  const ownerBytes = digestToBytes(recipientOwnerPk);

  // Any copy counts here, whoever put it on chain: an index whose ciphertext was seen once must not be used again.
  const mailsWith = mailsByCiphertext(ledger.mails);
  const isCtOnChain = (ct: Uint8Array): boolean => mailsWith(ct).length > 0;

  const floor = opts.minChannelIndex ?? 0;
  if (!Number.isInteger(floor) || floor < 0) throw new RangeError("minChannelIndex must be a non-negative integer");

  // One past the highest index seen on chain, and never below the caller's floor. Gaps below it are
  // never filled, by either path: a gap may be a first contact the ledger source is hiding.
  let next = floor;
  for (let idx = CONTACT_CHANNEL_INDICES - 1; idx >= next; idx--) {
    const coins64 = deriveDeterministicContactChannelCoins(senderSeed32, ownerBytes, recipientXwingPk, idx, scope);
    const { ciphertext: ct } = xwingEncapsulateDeterministic(recipientXwingPk, coins64);
    if (isCtOnChain(ct)) {
      next = idx + 1;
      break;
    }
  }

  if (opts.channelIndex !== undefined) {
    const idx = opts.channelIndex;
    if (!Number.isInteger(idx) || idx < 0 || idx >= CONTACT_CHANNEL_INDICES) {
      throw new RangeError(`channelIndex must be an integer in 0..${CONTACT_CHANNEL_INDICES - 1}`);
    }
    if (idx < next) {
      throw new Error(
        `Outgoing contact channelIndex ${idx} is below ${next}, the first index that is neither on-chain nor under minChannelIndex: it may already have been used. Use ${next} or higher to prevent AEAD nonce reuse.`,
      );
    }
    const coins64 = deriveDeterministicContactChannelCoins(senderSeed32, ownerBytes, recipientXwingPk, idx, scope);
    const built = sendStealthXwingDeterministic(recipientOwnerPk, recipientXwingPk, amount, assetId, coins64, opts.invRef);
    return { ...built, channelIndex: idx };
  }

  if (next >= CONTACT_CHANNEL_INDICES) {
    throw new Error(`No unused outgoing contact channelIndex found within 0..${CONTACT_CHANNEL_INDICES - 1}`);
  }
  const coins64 = deriveDeterministicContactChannelCoins(senderSeed32, ownerBytes, recipientXwingPk, next, scope);
  const built = sendStealthXwingDeterministic(recipientOwnerPk, recipientXwingPk, amount, assetId, coins64, opts.invRef);
  return { ...built, channelIndex: next };
}
