/**
 * Zero-KEM Portable Bearer Claim Links (`audb1…`, BIP-350 Bech32m).
 *
 * Anyone can create a claim link for any SPL / Token-2022 / native SOL asset, fund it with
 * ZERO `KemPage` rent (`n_kem = 0` via `0x09 Transact`, or 1-TX `0x02 Deposit`), and share
 * the `audb1…` token in a URL `#fragment` (never a query param so servers/referrers never log it).
 *
 * The recipient needs zero prior Audren account, zero contact channel, and (via `0x0B Exit` or a
 * Gateway) zero SOL to inspect and claim privately into their Vault or directly to any Solana address.
 *
 * Security note: A claim link is bearer-cash — whoever holds `audb1…` (including the sender until
 * claimed) can sweep the funded note. Treat `audb1…` like cash and sweep immediately on receipt.
 */

import { decodeBearerLink, encodeBearerLink } from "./address.js";
import {
  encodeDepositMemo,
  encodeTxMemo,
  type DepositMemoEncoded,
  type TxMemoEncoded,
} from "./memos.js";
import { bytesToHex, deriveAssetIdKb } from "./pda.js";
import { digestToBytes, type DigestKb } from "./poseidon2.js";
import { AudrenWallet, type GmaLedgerState, type RecoveredNote } from "./trees.js";

export interface BearerClaimLinkCreated {
  /** BIP-350 Bech32m bearer claim code (`audb1…`). */
  link: string;
  /** Fragment-safe share suffix (`#claim=audb1…`) — never sent in HTTP requests or referrer logs. */
  urlFragment: string;
  /** 32-byte random bearer seed encoded inside `link`. */
  bearerSeed: Uint8Array;
  /** 2-byte asset hint prefix of `deriveAssetIdKb(mint)`. */
  assetHint: Uint8Array;
  /** Full KoalaBear asset ID derived from `mint`. */
  assetId: DigestKb;
  /** Ephemeral wallet derived from `bearerSeed` (`wallet.view.selfSs` + `wallet.view.spendPk`). */
  wallet: AudrenWallet;
}

/**
 * Creates a fresh zero-KEM portable bearer claim link (`audb1…`) for any Solana mint.
 */
export function createBearerClaimLink(
  mint: string | Uint8Array,
  bearerSeed?: Uint8Array,
): BearerClaimLinkCreated {
  const seed = bearerSeed ? bearerSeed.slice() : crypto.getRandomValues(new Uint8Array(32));
  if (seed.length !== 32) {
    throw new RangeError("bearerSeed must be exactly 32 bytes");
  }
  const assetId = deriveAssetIdKb(mint);
  const assetHint = digestToBytes(assetId).slice(0, 2);
  const link = encodeBearerLink(seed, assetHint);
  const wallet = AudrenWallet.fromSeed(seed);
  return {
    link,
    urlFragment: `#claim=${link}`,
    bearerSeed: seed,
    assetHint,
    assetId,
    wallet,
  };
}

/**
 * Extracts a raw `audb1…` claim token from a bare string, `#claim=audb1…`, `#audb1…`, or full URL.
 * Rejects query-string placement (`?claim=`) unless explicitly parsed by caller? No — extracts cleanly
 * while preferring `#fragment` so apps never break if a user pastes a link, and exposes `viaFragment`.
 */
export function extractBearerLinkFromUrl(input: string): { link: string; viaFragment: boolean } | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  if (decodeBearerLink(trimmed)) {
    return { link: trimmed, viaFragment: false };
  }
  const hashIdx = trimmed.indexOf("#");
  if (hashIdx >= 0) {
    const frag = trimmed.slice(hashIdx + 1);
    const params = new URLSearchParams(frag);
    const candidate = params.get("claim") ?? params.get("link") ?? frag.replace(/^\/+/, "");
    if (candidate && decodeBearerLink(candidate)) {
      return { link: candidate, viaFragment: true };
    }
  }
  return null;
}

/**
 * Encodes a `13 B` zero-KEM `0x09 Transact` output memo directly to a bearer claim link wallet.
 * Guarantees `n_kem = 0` (`0 B` `KemPage` rent — ~86% cheaper than first-contact X-Wing sends!).
 */
export function buildBearerClaimLinkFundingMemo(
  bearerWallet: AudrenWallet,
  nf0: DigestKb,
  outSlot: 0 | 1 | 2,
  assetId: DigestKb,
  amount: bigint,
): TxMemoEncoded {
  return encodeTxMemo(
    bearerWallet.view.selfSs,
    nf0,
    outSlot,
    bearerWallet.view.spendPk,
    assetId,
    amount,
  );
}

/**
 * Encodes a `21 B` zero-KEM `0x02 Deposit` memo directly to a bearer claim link wallet (1-TX funding).
 */
export function buildBearerClaimLinkDepositMemo(
  bearerWallet: AudrenWallet,
  depNonce: Uint8Array,
  assetId: DigestKb,
  amount: bigint,
): DepositMemoEncoded {
  return encodeDepositMemo(
    bearerWallet.view.selfSs,
    depNonce,
    bearerWallet.view.spendPk,
    assetId,
    amount,
  );
}

export interface BearerClaimLinkInspection {
  status: "claimable" | "claimed_or_empty";
  link: string;
  wallet: AudrenWallet;
  assetHint: Uint8Array;
  unspentNotes: RecoveredNote[];
  /** Sum of unspent note amounts keyed by lowercase 64-char hex `digestToBytes(assetId)`. */
  totalByAssetHex: Record<string, bigint>;
}

/**
 * Decodes an `audb1…` claim link (or `#claim=audb1…` URL) and inspects its live claimable notes
 * directly against a verified `GmaLedgerState` (zero indexer required).
 */
export function inspectBearerClaimLink(
  linkOrUrl: string,
  ledger: GmaLedgerState,
  knownAssets: readonly DigestKb[],
): BearerClaimLinkInspection {
  const extracted = extractBearerLinkFromUrl(linkOrUrl);
  if (!extracted) {
    throw new Error("Invalid audb1 bearer claim link or URL fragment");
  }
  const dec = decodeBearerLink(extracted.link);
  if (!dec) {
    throw new Error("Invalid audb1 Bech32m checksum");
  }
  const wallet = AudrenWallet.fromSeed(dec.bearerSeed);
  const { unspent: unspentNotes } = wallet.view.recoverFromGma(ledger, [...knownAssets]);
  const totalByAssetHex: Record<string, bigint> = {};
  for (const note of unspentNotes) {
    const key = bytesToHex(digestToBytes(note.assetId));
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
