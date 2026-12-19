/**
 * Hybrid Post-Quantum X-Wing KEM (`draft-connolly-cfrg-xwing-kem-11`: ML-KEM-768 + X25519 + SHA3-256),
 * Audren Identity & Mode 2 Read-Only View Keys, `44 B` SelfBackup, `44 B` Rotatable Contact Channels,
 * and Unlinkable Ephemeral DeFi Keys + Dynamic Memos.
 *
 * Matches `crates/audren-stark-core/src/wallet.rs::pq_wallet` and official IETF X-Wing KATs byte-for-byte.
 */

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import {
  chacha20Poly1305DecryptDetached,
  chacha20Poly1305EncryptDetached,
  hkdfSha256,
} from "./aead.js";
import {
  CHANNEL_MEMO_LEN,
  DEFI_MEMO_LEN,
  DEFI_REC_LEN,
  KB_P,
  MLKEM768_CT_LEN,
  MLKEM768_EK_LEN,
  SELF_BACKUP_LEN,
  STEALTH_XWING_MAIL_LEN,
  VIEW_TAG_LEN,
  XWING_CT_LEN,
  XWING_LABEL,
  XWING_PK_LEN,
} from "./constants.js";
import { bytesEqual, concatBytes, digestFromSeed, sha256Slices, utf8 } from "./pda.js";
import {
  digestEqual,
  digestToBytes,
  hashNoteU64,
  hashPk,
  type AssetIdKb,
  type DigestKb,
} from "./poseidon2.js";

export const CH_DIR_INIT_TO_RESP = 0;

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

function u64le(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

function isZero32(b: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < 32; i++) acc |= b[i];
  return acc === 0;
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
// 2. Audren Identity, Mode 2 Read-Only View Key & DecryptedNote
// =============================================================================

export interface DecryptedNote {
  rho: DigestKb;
  amount: bigint;
  assetId: AssetIdKb;
  cm: DigestKb;
  /** Set for unlinkable ephemeral DeFi output/refund notes so the wallet can spend them immediately. */
  ephemSpendSk?: DigestKb;
}

export interface AudrenPublicAddress {
  ownerPk: DigestKb;
  xwingPk: Uint8Array; // 1,216 B
}

/** Derive non-spending 32-byte Mode 2 self-memo viewing key: `SHA256("AUDR-SELF-VIEW|" || spend_sk_bytes)`. */
export function deriveSelfViewKey(spendSk: DigestKb): Uint8Array {
  return sha256Slices(utf8("AUDR-SELF-VIEW|"), digestToBytes(spendSk));
}

export class AudrenIdentity {
  readonly spendSk: DigestKb;
  readonly ownerPk: DigestKb;
  readonly kem768Seed: Uint8Array; // 64 B
  readonly x25519Sk: Uint8Array; // 32 B
  readonly xwingPk: Uint8Array; // 1,216 B
  readonly selfViewKey: Uint8Array; // 32 B

  private constructor(
    spendSk: DigestKb,
    ownerPk: DigestKb,
    kem768Seed: Uint8Array,
    x25519Sk: Uint8Array,
    xwingPk: Uint8Array,
  ) {
    this.spendSk = spendSk;
    this.ownerPk = ownerPk;
    this.kem768Seed = kem768Seed;
    this.x25519Sk = x25519Sk;
    this.xwingPk = xwingPk;
    this.selfViewKey = deriveSelfViewKey(spendSk);
  }

  static fromSeed(masterSeed32: Uint8Array): AudrenIdentity {
    if (masterSeed32.length !== 32) {
      throw new RangeError(`Expected 32-byte master seed, got ${masterSeed32.length}`);
    }
    const spendSk = digestFromSeed("AUDR-SPEND-SK|", masterSeed32);
    const ownerPk = hashPk(spendSk);
    const mA = sha256Slices(utf8("AUDR-XWING-M768-A|"), masterSeed32);
    const mB = sha256Slices(utf8("AUDR-XWING-M768-B|"), masterSeed32);
    const kem768Seed = concatBytes(mA, mB);
    const { publicKey: pkM } = ml_kem768.keygen(kem768Seed);
    const x25519Sk = sha256Slices(utf8("AUDR-XWING-X25519|"), masterSeed32);
    const pkX = x25519.getPublicKey(x25519Sk);
    const xwingPk = concatBytes(pkM, pkX);
    return new AudrenIdentity(spendSk, ownerPk, kem768Seed, x25519Sk, xwingPk);
  }

  publicAddress(): AudrenPublicAddress {
    return { ownerPk: this.ownerPk.slice(), xwingPk: this.xwingPk.slice() };
  }

  /** Export Mode 2 read-only viewing material (ZERO `spendSk`!). */
  exportReadOnlyViewKey(): ReadOnlyViewKey {
    return new ReadOnlyViewKey(
      this.ownerPk.slice(),
      this.xwingPk.slice(),
      this.selfViewKey.slice(),
      this.kem768Seed.slice(),
      this.x25519Sk.slice(),
    );
  }
}

/** Mode 2 Read-Only Viewing Key — scans incoming X-Wing, Contact Channels & SelfBackups with ZERO `spendSk`! */
export class ReadOnlyViewKey {
  readonly ownerPk: DigestKb;
  readonly xwingPk: Uint8Array;
  readonly selfViewKey: Uint8Array;
  readonly kem768Seed: Uint8Array;
  readonly x25519Sk: Uint8Array;

  constructor(
    ownerPk: DigestKb,
    xwingPk: Uint8Array,
    selfViewKey: Uint8Array,
    kem768Seed: Uint8Array,
    x25519Sk: Uint8Array,
  ) {
    this.ownerPk = ownerPk;
    this.xwingPk = xwingPk;
    this.selfViewKey = selfViewKey;
    this.kem768Seed = kem768Seed;
    this.x25519Sk = x25519Sk;
  }

  openSelfBackup(viewTag: Uint8Array, backup44: Uint8Array, expectedCm?: DigestKb): DecryptedNote | null {
    return openSelfBackupWithViewKey(this.selfViewKey, this.ownerPk, viewTag, backup44, expectedCm);
  }

  receiveStealthXwing(
    mail1155: Uint8Array,
    expectedCm?: DigestKb,
  ): { note: DecryptedNote; channel: ContactChannel } | null {
    return receiveStealthXwingWithViewKeys(
      this.ownerPk,
      this.xwingPk,
      this.kem768Seed,
      this.x25519Sk,
      mail1155,
      expectedCm,
    );
  }
}

// =============================================================================
// 3. Seed-Recoverable Rotatable Contact Channels (`44 B` Random-Nonce Memos!)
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

  /** Forward-secure one-way symmetric ratchet (`rotEpoch += 1`). */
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

  sealPaymentRandom(
    dir: number,
    amount: bigint,
    assetId: AssetIdKb,
  ): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; memo44: Uint8Array } {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    return this.sealPaymentDeterministic(dir, nonce, amount, assetId);
  }

  sealPaymentDeterministic(
    dir: number,
    nonce12: Uint8Array,
    amount: bigint,
    assetId: AssetIdKb,
  ): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; memo44: Uint8Array } {
    if (nonce12.length !== 12) throw new RangeError("Channel nonce must be 12 bytes");
    const info = concatBytes(utf8("AUDREN-CONTACT-CH-PAY|||"), u32le(this.rotEpoch), new Uint8Array([dir & 0xff]));
    const okm = hkdfSha256(this.chKey, nonce12, info, 64);
    const rho = digestFromSeed("AUDR-CH-RHO|", okm.subarray(0, 32));
    const aeadKey = okm.subarray(32, 64);
    const cm = hashNoteU64(this.peerOwnerPk, rho, amount, assetId);

    const pt = new Uint8Array(16);
    const dv = new DataView(pt.buffer);
    dv.setBigUint64(0, amount, true);
    dv.setUint32(8, assetId[0] >>> 0, true);
    dv.setUint32(12, assetId[1] >>> 0, true);

    const aad = sha256Slices(
      utf8("AUDR-CH-AAD|"),
      digestToBytes(this.peerOwnerPk),
      u32le(this.rotEpoch),
      new Uint8Array([dir & 0xff]),
      nonce12,
    );
    const { ciphertext, tag } = chacha20Poly1305EncryptDetached(aeadKey, nonce12, aad, pt);
    const memo44 = new Uint8Array(CHANNEL_MEMO_LEN);
    memo44.set(nonce12, 0);
    memo44.set(ciphertext, 12);
    memo44.set(tag, 28);
    const viewTag = this.viewTagFor(dir, nonce12);
    return { rho, cm, viewTag, memo44 };
  }

  openPayment(
    dir: number,
    viewTag3: Uint8Array,
    memo44: Uint8Array,
    expectedCm?: DigestKb,
  ): DecryptedNote | null {
    if (viewTag3.length !== VIEW_TAG_LEN || memo44.length !== CHANNEL_MEMO_LEN) return null;
    const nonce = memo44.subarray(0, 12);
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
      memo44.subarray(12, 28),
      memo44.subarray(28, 44),
    );
    if (!pt) return null;

    const dv = new DataView(pt.buffer, pt.byteOffset, 16);
    const amount = dv.getBigUint64(0, true);
    const a0 = dv.getUint32(8, true);
    const a1 = dv.getUint32(12, true);
    if (a0 >= KB_P || a1 >= KB_P) return null;
    const assetId: AssetIdKb = [a0, a1];
    const cm = hashNoteU64(this.peerOwnerPk, rho, amount, assetId);
    if (expectedCm && !digestEqual(cm, expectedCm)) return null;
    return { rho, amount, assetId, cm };
  }

  /** Cold-scan across `0..=maxForwardRotations` without mutating `this`. */
  openPaymentAnyEpoch(
    dir: number,
    viewTag3: Uint8Array,
    memo44: Uint8Array,
    maxForwardRotations: number,
    expectedCm?: DigestKb,
  ): { rotEpoch: number; note: DecryptedNote } | null {
    const probe = this.clone();
    for (let step = 0; step <= maxForwardRotations; step++) {
      const note = probe.openPayment(dir, viewTag3, memo44, expectedCm);
      if (note) return { rotEpoch: probe.rotEpoch, note };
      if (step < maxForwardRotations) probe.rotate();
    }
    return null;
  }
}

// =============================================================================
// 4. First-Contact Hybrid X-Wing Stealth Mail (`1,155 B`)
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

export function sendStealthXwingDeterministic(
  bobOwnerPk: DigestKb,
  bobXwingPk: Uint8Array,
  amount: bigint,
  assetId: AssetIdKb,
  coins64: Uint8Array,
): { rho: DigestKb; cm: DigestKb; mail1155: Uint8Array; channel: ContactChannel } {
  const { sharedSecret: ssXwing, ciphertext: ctXwing } = xwingEncapsulateDeterministic(bobXwingPk, coins64);
  const { rho, aeadKey, nonce, viewTag } = deriveXwingNoteKeys(ssXwing, bobXwingPk, ctXwing);
  const cm = hashNoteU64(bobOwnerPk, rho, amount, assetId);

  const pt = new Uint8Array(16);
  const dv = new DataView(pt.buffer);
  dv.setBigUint64(0, amount, true);
  dv.setUint32(8, assetId[0] >>> 0, true);
  dv.setUint32(12, assetId[1] >>> 0, true);

  const aad = sha256Slices(utf8("AUDR-XW-AAD|"), digestToBytes(bobOwnerPk), ctXwing, viewTag);
  const { ciphertext, tag } = chacha20Poly1305EncryptDetached(aeadKey, nonce, aad, pt);

  const mail1155 = new Uint8Array(STEALTH_XWING_MAIL_LEN);
  mail1155.set(ctXwing, 0);
  mail1155.set(viewTag, XWING_CT_LEN);
  mail1155.set(ciphertext, XWING_CT_LEN + VIEW_TAG_LEN);
  mail1155.set(tag, XWING_CT_LEN + VIEW_TAG_LEN + 16);

  const channel = ContactChannel.fromXwingSharedSecret(bobOwnerPk, ssXwing, ctXwing);
  return { rho, cm, mail1155, channel };
}

export function sendStealthXwingRandom(
  bobOwnerPk: DigestKb,
  bobXwingPk: Uint8Array,
  amount: bigint,
  assetId: AssetIdKb,
): { rho: DigestKb; cm: DigestKb; mail1155: Uint8Array; channel: ContactChannel } {
  const coins64 = crypto.getRandomValues(new Uint8Array(64));
  return sendStealthXwingDeterministic(bobOwnerPk, bobXwingPk, amount, assetId, coins64);
}

export function receiveStealthXwingWithViewKeys(
  ownerPk: DigestKb,
  xwingPk: Uint8Array,
  kem768Seed64: Uint8Array,
  x25519Sk32: Uint8Array,
  mail1155: Uint8Array,
  expectedCm?: DigestKb,
): { note: DecryptedNote; channel: ContactChannel } | null {
  if (mail1155.length !== STEALTH_XWING_MAIL_LEN || xwingPk.length !== XWING_PK_LEN) return null;
  const ctM = mail1155.subarray(0, MLKEM768_CT_LEN);
  const ctX = mail1155.subarray(MLKEM768_CT_LEN, XWING_CT_LEN);
  const pkX = xwingPk.subarray(MLKEM768_EK_LEN, XWING_PK_LEN);

  let ssX: Uint8Array;
  try {
    ssX = x25519.getSharedSecret(x25519Sk32, ctX);
  } catch {
    return null;
  }
  if (isZero32(ssX)) return null;

  const { secretKey: dkM } = ml_kem768.keygen(kem768Seed64);
  const ssM = ml_kem768.decapsulate(ctM, dkM);
  const ssXwing = xwingCombine(ssM, ssX, ctX, pkX);

  const ctXwing = mail1155.subarray(0, XWING_CT_LEN);
  const wireVt = mail1155.subarray(XWING_CT_LEN, XWING_CT_LEN + VIEW_TAG_LEN);
  const { rho, aeadKey, nonce, viewTag: expVt } = deriveXwingNoteKeys(ssXwing, xwingPk, ctXwing);
  if (!bytesEqual(wireVt, expVt)) return null;

  const aad = sha256Slices(utf8("AUDR-XW-AAD|"), digestToBytes(ownerPk), ctXwing, wireVt);
  const pt = chacha20Poly1305DecryptDetached(
    aeadKey,
    nonce,
    aad,
    mail1155.subarray(XWING_CT_LEN + VIEW_TAG_LEN, XWING_CT_LEN + VIEW_TAG_LEN + 16),
    mail1155.subarray(XWING_CT_LEN + VIEW_TAG_LEN + 16, STEALTH_XWING_MAIL_LEN),
  );
  if (!pt) return null;

  const dv = new DataView(pt.buffer, pt.byteOffset, 16);
  const amount = dv.getBigUint64(0, true);
  const a0 = dv.getUint32(8, true);
  const a1 = dv.getUint32(12, true);
  if (a0 >= KB_P || a1 >= KB_P) return null;
  const assetId: AssetIdKb = [a0, a1];
  const cm = hashNoteU64(ownerPk, rho, amount, assetId);
  if (expectedCm && !digestEqual(cm, expectedCm)) return null;

  const channel = ContactChannel.fromXwingSharedSecret(ownerPk, ssXwing, ctXwing);
  return { note: { rho, amount, assetId, cm }, channel };
}

export function receiveStealthXwing(
  bob: AudrenIdentity,
  mail1155: Uint8Array,
  expectedCm?: DigestKb,
): { note: DecryptedNote; channel: ContactChannel } | null {
  return receiveStealthXwingWithViewKeys(
    bob.ownerPk,
    bob.xwingPk,
    bob.kem768Seed,
    bob.x25519Sk,
    mail1155,
    expectedCm,
  );
}

// =============================================================================
// 5. `44 B` HD SelfBackup (`AUDREN-SELF|`, Mode 2 Read-Only View Key Compatible!)
// =============================================================================

export function sealSelfBackupDeterministic(
  spendSk: DigestKb,
  ownerPk: DigestKb,
  amount: bigint,
  assetId: AssetIdKb,
  nonce12: Uint8Array,
): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; backup44: Uint8Array } {
  if (nonce12.length !== 12) throw new RangeError("SelfBackup nonce must be 12 bytes");
  if (!digestEqual(hashPk(spendSk), ownerPk)) {
    throw new Error("ownerPk does not match hashPk(spendSk)");
  }
  const svk = deriveSelfViewKey(spendSk);
  const okm = hkdfSha256(svk, nonce12, utf8("AUDREN-SELF|"), 67);
  const rho = digestFromSeed("AUDR-SELF-RHO|", okm.subarray(0, 32));
  const aeadKey = okm.subarray(32, 64);
  const viewTag = okm.slice(64, 67);
  const cm = hashNoteU64(ownerPk, rho, amount, assetId);

  const pt = new Uint8Array(16);
  const dv = new DataView(pt.buffer);
  dv.setBigUint64(0, amount, true);
  dv.setUint32(8, assetId[0] >>> 0, true);
  dv.setUint32(12, assetId[1] >>> 0, true);

  const aad = sha256Slices(utf8("AUDR-SELF-AAD|"), digestToBytes(ownerPk), nonce12, viewTag);
  const { ciphertext, tag } = chacha20Poly1305EncryptDetached(aeadKey, nonce12, aad, pt);
  const backup44 = new Uint8Array(SELF_BACKUP_LEN);
  backup44.set(nonce12, 0);
  backup44.set(ciphertext, 12);
  backup44.set(tag, 28);
  return { rho, cm, viewTag, backup44 };
}

export function sealSelfBackupRandom(
  spendSk: DigestKb,
  ownerPk: DigestKb,
  amount: bigint,
  assetId: AssetIdKb,
): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; backup44: Uint8Array } {
  const nonce12 = crypto.getRandomValues(new Uint8Array(12));
  return sealSelfBackupDeterministic(spendSk, ownerPk, amount, assetId, nonce12);
}

export function openSelfBackupWithViewKey(
  selfViewKey32: Uint8Array,
  ownerPk: DigestKb,
  viewTag3: Uint8Array,
  backup44: Uint8Array,
  expectedCm?: DigestKb,
): DecryptedNote | null {
  if (selfViewKey32.length !== 32 || viewTag3.length !== VIEW_TAG_LEN || backup44.length !== SELF_BACKUP_LEN) {
    return null;
  }
  const nonce = backup44.subarray(0, 12);
  const okm = hkdfSha256(selfViewKey32, nonce, utf8("AUDREN-SELF|"), 67);
  if (viewTag3[0] !== okm[64] || viewTag3[1] !== okm[65] || viewTag3[2] !== okm[66]) return null;
  const rho = digestFromSeed("AUDR-SELF-RHO|", okm.subarray(0, 32));
  const aeadKey = okm.subarray(32, 64);

  const aad = sha256Slices(utf8("AUDR-SELF-AAD|"), digestToBytes(ownerPk), nonce, viewTag3);
  const pt = chacha20Poly1305DecryptDetached(
    aeadKey,
    nonce,
    aad,
    backup44.subarray(12, 28),
    backup44.subarray(28, 44),
  );
  if (!pt) return null;

  const dv = new DataView(pt.buffer, pt.byteOffset, 16);
  const amount = dv.getBigUint64(0, true);
  const a0 = dv.getUint32(8, true);
  const a1 = dv.getUint32(12, true);
  if (a0 >= KB_P || a1 >= KB_P) return null;
  const assetId: AssetIdKb = [a0, a1];
  const cm = hashNoteU64(ownerPk, rho, amount, assetId);
  if (expectedCm && !digestEqual(cm, expectedCm)) return null;
  return { rho, amount, assetId, cm };
}

export function openSelfBackup(
  spendSk: DigestKb,
  ownerPk: DigestKb,
  viewTag3: Uint8Array,
  backup44: Uint8Array,
  expectedCm?: DigestKb,
): DecryptedNote | null {
  if (!digestEqual(hashPk(spendSk), ownerPk)) return null;
  return openSelfBackupWithViewKey(deriveSelfViewKey(spendSk), ownerPk, viewTag3, backup44, expectedCm);
}

// =============================================================================
// 6. Unlinkable Per-Swap Ephemeral DeFi Keys & On-Chain Dynamic Memos (`146 B`)
// =============================================================================

export interface EphemeralDefiBundle {
  defiNonce: Uint8Array; // 12 B
  ephemSk: DigestKb;
  ephemPk: DigestKb;
  dstRho: DigestKb;
  refundRho: DigestKb;
  viewTagDst: Uint8Array; // 3 B
  viewTagRef: Uint8Array; // 3 B
  maskDst: Uint8Array; // 16 B
  maskRef: Uint8Array; // 16 B
}

export function deriveDefiEphemeral(spendSk: DigestKb, defiNonce12: Uint8Array): EphemeralDefiBundle {
  if (defiNonce12.length !== 12) throw new RangeError("defiNonce must be 12 bytes");
  const okm = hkdfSha256(digestToBytes(spendSk), defiNonce12, utf8("AUDREN-DEFI-EPHEM|"), 134);
  const ephemSk = digestFromSeed("AUDR-DEFI-SK|", okm.subarray(0, 32));
  const ephemPk = hashPk(ephemSk);
  const dstRho = digestFromSeed("AUDR-DEFI-DRHO|", okm.subarray(32, 64));
  const refundRho = digestFromSeed("AUDR-DEFI-RRHO|", okm.subarray(64, 96));
  return {
    defiNonce: defiNonce12.slice(),
    ephemSk,
    ephemPk,
    dstRho,
    refundRho,
    maskDst: okm.slice(96, 112),
    maskRef: okm.slice(112, 128),
    viewTagDst: okm.slice(128, 131),
    viewTagRef: okm.slice(131, 134),
  };
}

export function deriveDefiEphemeralRandom(spendSk: DigestKb): EphemeralDefiBundle {
  return deriveDefiEphemeral(spendSk, crypto.getRandomValues(new Uint8Array(12)));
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
  isRefund: boolean,
  viewTag3: Uint8Array,
  memo44: Uint8Array,
  expectedCm: DigestKb,
): DecryptedNote | null {
  if (viewTag3.length !== VIEW_TAG_LEN || memo44.length !== DEFI_MEMO_LEN) return null;
  const defiNonce = memo44.subarray(0, 12);
  const b = deriveDefiEphemeral(spendSk, defiNonce);
  const expVt = isRefund ? b.viewTagRef : b.viewTagDst;
  const mask = isRefund ? b.maskRef : b.maskDst;
  const rho = isRefund ? b.refundRho : b.dstRho;
  if (!bytesEqual(viewTag3, expVt)) return null;

  const pt = new Uint8Array(16);
  for (let i = 0; i < 16; i++) pt[i] = memo44[12 + i] ^ mask[i];
  const dv = new DataView(pt.buffer);
  const amount = dv.getBigUint64(0, true);
  const a0 = dv.getUint32(8, true);
  const a1 = dv.getUint32(12, true);
  if (a0 >= KB_P || a1 >= KB_P) return null;
  const assetId: AssetIdKb = [a0, a1];
  const cm = hashNoteU64(b.ephemPk, rho, amount, assetId);
  if (!digestEqual(cm, expectedCm)) return null;
  return { rho, amount, assetId, cm, ephemSpendSk: b.ephemSk };
}

/** Deterministically derive a fresh 64-byte X-Wing encapsulation seed for outgoing Contact Channel recovery (`epoch = 0, 1, ...`). */
export function deriveDeterministicContactChannelCoins(
  senderSeed32: Uint8Array,
  recipientOwnerPk32: Uint8Array,
  recipientXwingPk: Uint8Array,
  epoch = 0,
): Uint8Array {
  const ep = u32le(epoch);
  const p0 = sha256Slices(utf8("AUDR-CHAN-COINS0|"), senderSeed32, recipientOwnerPk32, recipientXwingPk, ep);
  const p1 = sha256Slices(utf8("AUDR-CHAN-COINS1|"), senderSeed32, recipientOwnerPk32, recipientXwingPk, ep);
  return concatBytes(p0, p1);
}

export { u64le };
