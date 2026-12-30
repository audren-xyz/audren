/**
 * BIP-350 Bech32m Addresses & Portable Bearer Links for Audren (payload version byte `0x02`).
 */

import {
  ADDRESS_PAYLOAD_VERSION,
  FVK_BYTES_LEN,
  HRP_ADDRESS_COMPACT,
  HRP_ADDRESS_FULL,
  HRP_BEARER,
  HRP_FVK,
  HRP_IVK,
  IVK_BYTES_LEN,
  PROOF_ASM_CAP,
  XWING_PK_LEN,
} from "./constants.js";
import { base58Encode, pubkeyBytes } from "./pda.js";

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST = 0x2bc830a3;
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = (((chk & 0x01ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) {
      if ((b >>> i) & 1) chk = (chk ^ GEN[i]) >>> 0;
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function convertBits(data: Uint8Array | number[], from: number, to: number, pad: boolean): number[] | null {
  let acc = 0;
  let bits = 0;
  const maxv = (1 << to) - 1;
  const out: number[] = [];
  for (const v of data) {
    if (v >>> from !== 0) return null;
    acc = (acc << from) | v;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv) !== 0) {
    return null;
  }
  return out;
}

export function encodeBech32m(hrp: string, payload: Uint8Array): string {
  const data5 = convertBits(payload, 8, 5, true);
  if (!data5) throw new Error("Bech32m 8->5 conversion failed");
  const pm = (polymod([...hrpExpand(hrp), ...data5, 0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST) >>> 0;
  let out = hrp + "1";
  for (const d of data5) out += CHARSET[d];
  for (let i = 0; i < 6; i++) out += CHARSET[(pm >>> (5 * (5 - i))) & 31];
  return out;
}

export function decodeBech32m(s: string): { hrp: string; payload: Uint8Array } | null {
  const lower = s.toLowerCase();
  if (s !== lower && s !== s.toUpperCase()) return null;
  const pos = lower.lastIndexOf("1");
  if (pos < 1 || pos + 7 > lower.length) return null;
  const hrp = lower.slice(0, pos);
  const data5: number[] = [];
  for (let i = pos + 1; i < lower.length; i++) {
    const idx = CHARSET.indexOf(lower[i]);
    if (idx < 0) return null;
    data5.push(idx);
  }
  if (polymod([...hrpExpand(hrp), ...data5]) !== BECH32M_CONST) return null;
  const payload = convertBits(data5.slice(0, -6), 5, 8, false);
  if (!payload) return null;
  return { hrp, payload: Uint8Array.from(payload) };
}

/**
 * Short address (`aud1…`): the id of the wallet's receiving keys (`deriveKeyId`) and the Solana address under which they
 * are registered. It commits to both keys, so whoever pays it only has to compare the registered keys with `keyId`.
 */
export function encodeCompactAddress(keyId: Uint8Array, solanaOwner: string | Uint8Array): string {
  if (keyId.length !== 32) throw new RangeError("keyId must be 32 bytes");
  const buf = new Uint8Array(65);
  buf[0] = ADDRESS_PAYLOAD_VERSION;
  buf.set(keyId, 1);
  buf.set(pubkeyBytes(solanaOwner), 33);
  return encodeBech32m(HRP_ADDRESS_COMPACT, buf);
}

export function decodeCompactAddress(addr: string): { keyId: Uint8Array; solanaOwner: string } | null {
  const dec = decodeBech32m(addr);
  if (!dec || dec.hrp !== HRP_ADDRESS_COMPACT || dec.payload.length !== 65 || dec.payload[0] !== ADDRESS_PAYLOAD_VERSION) {
    return null;
  }
  return { keyId: dec.payload.slice(1, 33), solanaOwner: base58Encode(dec.payload.subarray(33, 65)) };
}

export function encodeFullAddress(spendPk: Uint8Array, xwingPk: Uint8Array): string {
  if (spendPk.length !== 32 || xwingPk.length !== XWING_PK_LEN) throw new Error("Invalid full address inputs");
  const buf = new Uint8Array(1 + 32 + XWING_PK_LEN);
  buf[0] = ADDRESS_PAYLOAD_VERSION;
  buf.set(spendPk, 1);
  buf.set(xwingPk, 33);
  return encodeBech32m(HRP_ADDRESS_FULL, buf);
}

export function decodeFullAddress(addr: string): { spendPk: Uint8Array; xwingPk: Uint8Array } | null {
  const dec = decodeBech32m(addr);
  if (!dec || dec.hrp !== HRP_ADDRESS_FULL || dec.payload.length !== 1 + 32 + XWING_PK_LEN || dec.payload[0] !== ADDRESS_PAYLOAD_VERSION) {
    return null;
  }
  return { spendPk: dec.payload.slice(1, 33), xwingPk: dec.payload.slice(33) };
}

export function encodeBearerLink(bearerSeed: Uint8Array, assetHint: Uint8Array): string {
  if (bearerSeed.length !== 32 || assetHint.length !== 2) throw new Error("Invalid bearer link inputs");
  const buf = new Uint8Array(35);
  buf[0] = ADDRESS_PAYLOAD_VERSION;
  buf.set(bearerSeed, 1);
  buf.set(assetHint, 33);
  return encodeBech32m(HRP_BEARER, buf);
}

export function decodeBearerLink(link: string): { bearerSeed: Uint8Array; assetHint: Uint8Array } | null {
  const dec = decodeBech32m(link);
  if (!dec || dec.hrp !== HRP_BEARER || dec.payload.length !== 35 || dec.payload[0] !== ADDRESS_PAYLOAD_VERSION) {
    return null;
  }
  return { bearerSeed: dec.payload.slice(1, 33), assetHint: dec.payload.slice(33, 35) };
}

/** Shows that a full viewing key belongs to its vault (`proveFvk`, `verifyFvk`). */
export interface FvkProof {
  /** Surplus commitment of the proof. */
  remCm: Uint8Array; // 32 B
  proofBytes: Uint8Array;
}

/** Encode a 192-byte full viewing key and the proof about it as `audfvk1…`. */
export function encodeFvk(fvkBytes: Uint8Array, proof: FvkProof): string {
  if (fvkBytes.length !== FVK_BYTES_LEN) throw new RangeError(`Expected ${FVK_BYTES_LEN} B FVK`);
  if (proof?.remCm?.length !== 32 || !(proof.proofBytes?.length > 0) || proof.proofBytes.length > PROOF_ASM_CAP) {
    throw new RangeError("A full viewing key is written together with its proof. Make one with proveFvk.");
  }
  const buf = new Uint8Array(1 + FVK_BYTES_LEN + 32 + proof.proofBytes.length);
  buf[0] = ADDRESS_PAYLOAD_VERSION;
  buf.set(fvkBytes, 1);
  buf.set(proof.remCm, 1 + FVK_BYTES_LEN);
  buf.set(proof.proofBytes, 1 + FVK_BYTES_LEN + 32);
  return encodeBech32m(HRP_FVK, buf);
}

/**
 * Splits an `audfvk1…` string into the key and its proof. This does NOT check the proof: use `verifyFvk` for a key
 * somebody gave you.
 */
export function decodeFvk(s: string): { fvkBytes: Uint8Array; proof: FvkProof } | null {
  const dec = decodeBech32m(s);
  const min = 1 + FVK_BYTES_LEN + 32;
  if (
    !dec ||
    dec.hrp !== HRP_FVK ||
    dec.payload.length <= min ||
    dec.payload.length > min + PROOF_ASM_CAP ||
    dec.payload[0] !== ADDRESS_PAYLOAD_VERSION
  ) {
    return null;
  }
  return {
    fvkBytes: dec.payload.slice(1, 1 + FVK_BYTES_LEN),
    proof: { remCm: dec.payload.slice(1 + FVK_BYTES_LEN, min), proofBytes: dec.payload.slice(min) },
  };
}

/** Encode a 128-byte Merchant `IncomingViewingKey` (`audivk1…`, BIP-350 Bech32m). */
export function encodeIvk(ivkBytes128: Uint8Array): string {
  if (ivkBytes128.length !== IVK_BYTES_LEN) throw new RangeError(`Expected ${IVK_BYTES_LEN} B IVK`);
  const buf = new Uint8Array(1 + IVK_BYTES_LEN);
  buf[0] = ADDRESS_PAYLOAD_VERSION;
  buf.set(ivkBytes128, 1);
  return encodeBech32m(HRP_IVK, buf);
}

/** Decode an `audivk1…` Bech32m Merchant `IncomingViewingKey` into its canonical 128 bytes. */
export function decodeIvk(s: string): Uint8Array | null {
  const dec = decodeBech32m(s);
  if (!dec || dec.hrp !== HRP_IVK || dec.payload.length !== 1 + IVK_BYTES_LEN || dec.payload[0] !== ADDRESS_PAYLOAD_VERSION) {
    return null;
  }
  return dec.payload.slice(1);
}
