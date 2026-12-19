/**
 * BIP-350 Bech32m Addresses & Portable Bearer Links for Audren (`ver = 0x01`).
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
  XWING_PK_LEN,
} from "./constants.js";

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

export function encodeCompactAddress(spendPk: Uint8Array, kemId: Uint8Array): string {
  if (spendPk.length !== 32 || kemId.length !== 32) throw new Error("Invalid compact address inputs");
  const buf = new Uint8Array(65);
  buf[0] = ADDRESS_PAYLOAD_VERSION;
  buf.set(spendPk, 1);
  buf.set(kemId, 33);
  return encodeBech32m(HRP_ADDRESS_COMPACT, buf);
}

export function decodeCompactAddress(addr: string): { spendPk: Uint8Array; kemId: Uint8Array } | null {
  const dec = decodeBech32m(addr);
  if (!dec || dec.hrp !== HRP_ADDRESS_COMPACT || dec.payload.length !== 65 || dec.payload[0] !== ADDRESS_PAYLOAD_VERSION) {
    return null;
  }
  return { spendPk: dec.payload.slice(1, 33), kemId: dec.payload.slice(33, 65) };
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

/** Encode a 192-byte Watch-Only `FullViewingKey` (`audfvk1…`, BIP-350 Bech32m, `ver = 0x01`). */
export function encodeFvk(fvkBytes192: Uint8Array): string {
  if (fvkBytes192.length !== FVK_BYTES_LEN) throw new RangeError(`Expected ${FVK_BYTES_LEN} B FVK`);
  const buf = new Uint8Array(1 + FVK_BYTES_LEN);
  buf[0] = ADDRESS_PAYLOAD_VERSION;
  buf.set(fvkBytes192, 1);
  return encodeBech32m(HRP_FVK, buf);
}

/** Decode an `audfvk1…` Bech32m Watch-Only `FullViewingKey` into its canonical 192 bytes. */
export function decodeFvk(s: string): Uint8Array | null {
  const dec = decodeBech32m(s);
  if (!dec || dec.hrp !== HRP_FVK || dec.payload.length !== 1 + FVK_BYTES_LEN || dec.payload[0] !== ADDRESS_PAYLOAD_VERSION) {
    return null;
  }
  return dec.payload.slice(1);
}

/** Encode a 128-byte Merchant `IncomingViewingKey` (`audivk1…`, BIP-350 Bech32m, `ver = 0x01`). */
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
