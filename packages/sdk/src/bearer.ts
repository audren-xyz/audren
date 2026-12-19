/**
 * Zero-KEM Portable Bearer Claim Links (`audb1…`, BIP-350 Bech32m).
 *
 * Anyone can create a claim link for any SPL / Token-2022 / Native SOL asset, fund it with
 * ZERO `CiphertextPage` rent (1-TX `0x03 DepositMasp` or `0x04 SpendMasp` using a compact `55 B` SelfBackup
 * encrypted to the bearer wallet), and share the `audb1…` token in a URL `#fragment`.
 *
 * Matches `crates/audren-client/src/lib.rs::derive_bearer_note_keys` byte-for-byte.
 */

import { decodeBearerLink, encodeBearerLink } from "./address.js";
import { bytesToHex, deriveAssetId, digestFromSeed, sha256Slices, utf8 } from "./pda.js";
import { assetIdToBytes, type AssetIdKb, type DigestKb } from "./poseidon2.js";
import { AudrenWallet, type AudrenLedgerState, type ImtClient, type RecoveredNote } from "./trees.js";
import { sealSelfBackupDeterministic, sealSelfBackupRandom } from "./xwing.js";

export const DOM_BEARER_SENDER_SEED = "AUDR-BEARER-SENDER|";

export interface BearerClaimLinkCreated {
  link: string;
  urlFragment: string;
  bearerSeed: Uint8Array;
  assetHint: Uint8Array;
  assetId: AssetIdKb;
  wallet: AudrenWallet;
  linkIndex?: bigint;
}

export interface DiscoveredSenderBearerLink {
  linkIndex: bigint;
  status: "claimable" | "claimed";
  link: string;
  urlFragment: string;
  bearerSeed: Uint8Array;
  assetHint: Uint8Array;
  wallet: AudrenWallet;
  allNotes: RecoveredNote[];
  unspentNotes: RecoveredNote[];
  totalUnspentByAssetHex: Record<string, bigint>;
}

/** Deterministic sender-owned bearer seed (`SHA256("AUDR-BEARER-SENDER|" || masterSeed32 || linkIndex_le)`).
 * Matches `crates/audren-client/src/lib.rs::derive_sender_bearer_seed` byte-for-byte. */
export function deriveSenderBearerSeed(masterSeed32: Uint8Array, linkIndex: number | bigint): Uint8Array {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const idx = typeof linkIndex === "bigint" ? linkIndex : BigInt(linkIndex);
  if (idx < 0n || idx > 0xffff_ffff_ffff_ffffn) throw new RangeError("linkIndex must be a uint64 >= 0");
  const idxBuf = new Uint8Array(8);
  new DataView(idxBuf.buffer).setBigUint64(0, idx, true);
  return sha256Slices(utf8(DOM_BEARER_SENDER_SEED), masterSeed32, idxBuf);
}

/** Creates a deterministic seed-recoverable outbound Bearer Claim Link (`audb1…`) at `linkIndex`.
 * Allows the sender to scan and reclaim unclaimed links purely from their 32-byte recovery seed! */
export function createSenderBearerClaimLink(
  masterSeed32: Uint8Array,
  linkIndex: number | bigint,
  mint: string | Uint8Array,
): BearerClaimLinkCreated {
  const idx = typeof linkIndex === "bigint" ? linkIndex : BigInt(linkIndex);
  const seed = deriveSenderBearerSeed(masterSeed32, idx);
  return { ...createBearerClaimLink(mint, seed), linkIndex: idx };
}

/** Cold-scans `AudrenLedgerState` for outbound seed-derived Bearer Claim Links using BIP-44 gap scanning.
 * Claimed links reset the gap counter so later unclaimed links are always found. */
export function scanSenderBearerLinks(
  masterSeed32: Uint8Array,
  ledger: AudrenLedgerState,
  opts?: {
    spentNullifiers?: ReadonlySet<string> | ImtClient;
    startIndex?: number | bigint;
    maxScan?: number;
    gapLimit?: number;
  },
): { links: DiscoveredSenderBearerLink[]; nextUnusedIndex: bigint } {
  if (masterSeed32.length !== 32) throw new RangeError("masterSeed must be exactly 32 bytes");
  const start = BigInt(opts?.startIndex ?? 0);
  const maxScan = Math.min(Math.max(1, opts?.maxScan ?? 256), 4096);
  const gapLimit = Math.max(1, opts?.gapLimit ?? 20);
  const links: DiscoveredSenderBearerLink[] = [];
  let gap = 0;
  let nextUnusedIndex = start;
  const spent: ReadonlySet<string> | ImtClient =
    opts?.spentNullifiers ??
    (Array.isArray(ledger.spentNullifiers)
      ? new Set(ledger.spentNullifiers.map((nf) => bytesToHex(nf)))
      : new Set<string>());
  for (let off = 0; off < maxScan; off++) {
    const linkIndex = start + BigInt(off);
    const bearerSeed = deriveSenderBearerSeed(masterSeed32, linkIndex);
    const { wallet } = deriveBearerNoteKeys(bearerSeed);
    const { notes: allNotes, unspent: unspentNotes } = wallet.recoverFromLedger(ledger, { spentNullifiers: spent });
    if (allNotes.length === 0) {
      gap += 1;
      if (gap >= gapLimit) break;
      continue;
    }
    gap = 0;
    nextUnusedIndex = linkIndex + 1n;
    const assetHint = assetIdToBytes(allNotes[0].assetId).slice(0, 2);
    const link = encodeBearerLink(bearerSeed, assetHint);
    const totalUnspentByAssetHex: Record<string, bigint> = {};
    for (const note of unspentNotes) {
      const key = bytesToHex(assetIdToBytes(note.assetId));
      totalUnspentByAssetHex[key] = (totalUnspentByAssetHex[key] ?? 0n) + note.amount;
    }
    links.push({
      linkIndex,
      status: unspentNotes.length > 0 ? "claimable" : "claimed",
      link,
      urlFragment: `#claim=${link}`,
      bearerSeed,
      assetHint,
      wallet,
      allNotes,
      unspentNotes,
      totalUnspentByAssetHex,
    });
  }
  return { links, nextUnusedIndex };
}

/** Deterministic bearer key + note `rho` derivation matching Rust `derive_bearer_keys`. */
export function deriveBearerNoteKeys(bearerSeed32: Uint8Array): {
  wallet: AudrenWallet;
  rho: DigestKb;
} {
  if (bearerSeed32.length !== 32) throw new RangeError("bearerSeed must be exactly 32 bytes");
  const idSeed = sha256Slices(utf8("AUDR-BEARER-ID|"), bearerSeed32);
  const wallet = AudrenWallet.fromSeed(idSeed);
  const rho = digestFromSeed("AUDR-BEARER-RHO|", bearerSeed32);
  return { wallet, rho };
}

/** Creates a fresh zero-KEM portable bearer claim link (`audb1…`) for any Solana mint (or `[0;32]` for Native SOL). */
export function createBearerClaimLink(
  mint: string | Uint8Array,
  bearerSeed?: Uint8Array,
): BearerClaimLinkCreated {
  const seed = bearerSeed ? bearerSeed.slice() : crypto.getRandomValues(new Uint8Array(32));
  if (seed.length !== 32) throw new RangeError("bearerSeed must be exactly 32 bytes");
  const assetId = deriveAssetId(mint);
  const assetHint = assetIdToBytes(assetId).slice(0, 2);
  const link = encodeBearerLink(seed, assetHint);
  const { wallet } = deriveBearerNoteKeys(seed);
  return {
    link,
    urlFragment: `#claim=${link}`,
    bearerSeed: seed,
    assetHint,
    assetId,
    wallet,
  };
}

export function extractBearerLinkFromUrl(input: string): { link: string; viaFragment: boolean } | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  if (decodeBearerLink(trimmed)) return { link: trimmed, viaFragment: false };
  const hashIdx = trimmed.indexOf("#");
  if (hashIdx >= 0) {
    const frag = trimmed.slice(hashIdx + 1);
    const params = new URLSearchParams(frag);
    const candidate = params.get("claim") ?? params.get("link") ?? frag.replace(/^\/+/, "");
    if (candidate && decodeBearerLink(candidate)) return { link: candidate, viaFragment: true };
  }
  return null;
}

/** Encodes a `55 B` zero-KEM memo directly to the bearer wallet (`0x03 DepositMasp` or `0x04 SpendMasp`). */
export function sealBearerFundingMemo(
  bearerWallet: AudrenWallet,
  amount: bigint,
  assetId: AssetIdKb,
  nonce12?: Uint8Array,
  invRef?: Uint8Array | string,
): { rho: DigestKb; cm: DigestKb; viewTag: Uint8Array; backup55: Uint8Array } {
  return nonce12
    ? sealSelfBackupDeterministic(bearerWallet.selfBackupKey, bearerWallet.ownerPk, amount, assetId, nonce12, invRef)
    : sealSelfBackupRandom(bearerWallet.selfBackupKey, bearerWallet.ownerPk, amount, assetId, invRef);
}

export interface BearerClaimLinkInspection {
  status: "claimable" | "claimed_or_empty";
  link: string;
  wallet: AudrenWallet;
  assetHint: Uint8Array;
  unspentNotes: RecoveredNote[];
  totalByAssetHex: Record<string, bigint>;
}

/** Decodes an `audb1…` claim link and inspects its live claimable notes directly against a verified `AudrenLedgerState`. */
export function inspectBearerClaimLink(
  linkOrUrl: string,
  ledger: AudrenLedgerState,
  spentNullifiers?: ReadonlySet<string> | ImtClient,
): BearerClaimLinkInspection {
  const extracted = extractBearerLinkFromUrl(linkOrUrl);
  if (!extracted) throw new Error("Invalid audb1 bearer claim link or URL fragment");
  const dec = decodeBearerLink(extracted.link);
  if (!dec) throw new Error("Invalid audb1 Bech32m checksum");
  const { wallet } = deriveBearerNoteKeys(dec.bearerSeed);
  const { unspent: unspentNotes } = wallet.recoverFromLedger(ledger, { spentNullifiers });
  const totalByAssetHex: Record<string, bigint> = {};
  for (const note of unspentNotes) {
    const key = bytesToHex(assetIdToBytes(note.assetId));
    totalByAssetHex[key] = (totalByAssetHex[key] ?? 0n) + note.amount;
  }
  return {
    status: unspentNotes.length > 0 ? "claimable" : "claimed_or_empty",
    link: extracted.link,
    wallet,
    assetHint: dec.assetHint,
    unspentNotes,
    totalByAssetHex,
  };
}
