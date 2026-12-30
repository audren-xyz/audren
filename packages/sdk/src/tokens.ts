/**
 * Pure On-Chain Multi-Asset Registry, Exact BigInt Decimal Formatting/Parsing,
 * Token-2022 TLV Extension Parser (`TransferFeeConfig`, `PermanentDelegate`, `TransferHook`, `TokenMetadata`),
 * and Metaplex Token Metadata PDA Reader — zero third-party API dependencies.
 */

import {
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT,
  USDC_MINT_DEVNET,
  WSOL_MINT,
} from "./constants.js";
import { stripUnsafeText } from "./http.js";
import { base58Decode, base58Encode, canonicalClusterName, findProgramAddress, U64_MAX, utf8 } from "./pda.js";

export const METAPLEX_METADATA_PROGRAM_ID = "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s";
export const USDT_MINT_MAINNET = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
export const USDS_MINT_MAINNET = "USDSwr9ApdHk5bvJKMjzff41FfuX8bSxdKcR81vTwcA";

const T22_EXT_TRANSFER_FEE_CONFIG = 1;
const T22_EXT_DEFAULT_ACCOUNT_STATE = 6;
const T22_EXT_NON_TRANSFERABLE = 9;
const T22_EXT_PERMANENT_DELEGATE = 12;
const T22_EXT_TRANSFER_HOOK = 14;
const T22_EXT_TOKEN_METADATA = 19;

export interface TokenDescriptor {
  mint: string;
  symbol: string;
  name: string;
  decimals: number;
  tokenProgram: string;
  verified: boolean;
  isToken2022: boolean;
  /** Shortened base58 mint label (e.g. `EPjF…Dt1v`) to prevent lookalike token spoofing. */
  shortMint: string;
  hasPermanentDelegate?: boolean;
  isNonTransferable?: boolean;
  defaultFrozen?: boolean;
  hasTransferFee?: boolean;
  transferFeeBps?: number;
  transferFeeMax?: bigint;
  /** True iff `TransferFeeConfig` has distinct older/newer fees at `newerEpoch > 0` and no Solana epoch was supplied. */
  transferFeeEpochUnknown?: boolean;
  hasTransferHook?: boolean;
  transferHookProgram?: string;
  ataSpace?: number;
  unsupportedReason?: string;
  isCardSupported: boolean;
}

export function shortMintLabel(mint: string): string {
  if (!mint || mint.length <= 10) return mint;
  return `${mint.slice(0, 4)}…${mint.slice(-4)}`;
}

/**
 * Curated verified Mainnet & Devnet Solana tokens (ZERO PermanentDelegate mints in defaults —
 * e.g. PYUSD and USDG carry active Token-2022 PermanentDelegate extensions on Mainnet and are
 * detected & explained automatically on-chain).
 */
export const WELL_KNOWN_TOKENS_MAINNET: ReadonlyArray<{
  mint: string;
  symbol: string;
  name: string;
  decimals: number;
  tokenProgram: string;
}> = [
  { mint: WSOL_MINT, symbol: "SOL", name: "Solana", decimals: 9, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: USDC_MINT, symbol: "USDC", name: "USD Coin", decimals: 6, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: USDT_MINT_MAINNET, symbol: "USDT", name: "Tether USD", decimals: 6, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: USDS_MINT_MAINNET, symbol: "USDS", name: "USDS", decimals: 6, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN", symbol: "JUP", name: "Jupiter", decimals: 6, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263", symbol: "BONK", name: "Bonk", decimals: 5, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn", symbol: "JitoSOL", name: "Jito Staked SOL", decimals: 9, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So", symbol: "mSOL", name: "Marinade Staked SOL", decimals: 9, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "bSo13r4TkiE4KumL71LsHTPpL2euBYLFx6h9HP3piy1", symbol: "bSOL", name: "BlazeStake Staked SOL", decimals: 9, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "5oVNBeEEQvYi1cX3ir8Dx5n1P7pdxydbGF2X4TxVusJm", symbol: "INF", name: "Sanctum Infinity", decimals: 9, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm", symbol: "WIF", name: "dogwifhat", decimals: 6, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R", symbol: "RAY", name: "Raydium", decimals: 6, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "orcaEKTdK7LKz57vaAYr9QeNsVEPfiu6QeMU1kektZE", symbol: "ORCA", name: "Orca", decimals: 6, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3", symbol: "PYTH", name: "Pyth Network", decimals: 6, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "rndrizKT3MK1iimdxRdWabcF7Zg7AR5T4nud4EkHBof", symbol: "RENDER", name: "Render Token", decimals: 8, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "hntyVP6YFm1Hg25TN9WGLqM12b8TQmcknKrdu1oxWux", symbol: "HNT", name: "Helium", decimals: 8, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "cbbtcf3aa214zXHbiAZQwf4122FBYbraNdFqgw4iMij", symbol: "cbBTC", name: "Coinbase Wrapped BTC", decimals: 8, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh", symbol: "WBTC", name: "Wrapped BTC (Portal)", decimals: 8, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: "7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs", symbol: "WETH", name: "Wrapped Ether (Portal)", decimals: 8, tokenProgram: SPL_TOKEN_PROGRAM_ID },
];

export const WELL_KNOWN_TOKENS_DEVNET: ReadonlyArray<{
  mint: string;
  symbol: string;
  name: string;
  decimals: number;
  tokenProgram: string;
}> = [
  { mint: WSOL_MINT, symbol: "SOL", name: "Solana", decimals: 9, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  { mint: USDC_MINT_DEVNET, symbol: "USDC", name: "USD Coin (Devnet)", decimals: 6, tokenProgram: SPL_TOKEN_PROGRAM_ID },
];

export function getWellKnownTokens(cluster: "mainnet-beta" | "devnet" | "localnet"): TokenDescriptor[] {
  const list = canonicalClusterName(cluster) === "mainnet-beta" ? WELL_KNOWN_TOKENS_MAINNET : WELL_KNOWN_TOKENS_DEVNET;
  return list.map((t) => ({
    ...t,
    verified: true,
    isToken2022: t.tokenProgram === TOKEN_2022_PROGRAM_ID,
    shortMint: shortMintLabel(t.mint),
    ataSpace: t.tokenProgram === TOKEN_2022_PROGRAM_ID ? 170 : 165,
    isCardSupported: true,
  }));
}

export function lookupWellKnownToken(
  mint: string,
  cluster: "mainnet-beta" | "devnet" | "localnet",
): TokenDescriptor | undefined {
  return getWellKnownTokens(cluster).find((t) => t.mint === mint);
}

/**
 * Exact decimal-string-to-`bigint` parser (zero floating-point rounding drift, handles `0` decimals,
 * rejects negative/NaN/overflow > `u64::MAX`, and rejects more fractional digits than `decimals`).
 */
export function parseTokenAmount(uiInput: string, decimals: number): bigint {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    throw new RangeError(`Invalid token decimals: ${decimals}`);
  }
  const s = uiInput.trim();
  if (!s) throw new Error("Amount is required.");
  if (s.includes(",")) {
    throw new Error("Use a period (.) for decimals — commas are not allowed.");
  }
  if (!/^\d+(?:\.\d*)?$/.test(s) && !/^\.\d+$/.test(s)) {
    throw new Error(`Invalid numeric amount '${uiInput}'.`);
  }
  const [wholeRaw, fracRaw = ""] = s.split(".");
  if (decimals === 0 && fracRaw.length > 0 && /[1-9]/.test(fracRaw)) {
    throw new Error("This token has 0 decimals; enter a whole number.");
  }
  if (fracRaw.length > decimals) {
    throw new Error(`Amount '${uiInput}' exceeds this token's ${decimals} decimal places.`);
  }
  const whole = wholeRaw.length > 0 ? BigInt(wholeRaw) : 0n;
  const fracPadded = fracRaw.padEnd(decimals, "0");
  const frac = fracPadded.length > 0 ? BigInt(fracPadded) : 0n;
  let scale = 1n;
  for (let i = 0; i < decimals; i++) scale *= 10n;
  const total = whole * scale + frac;
  if (total > U64_MAX) {
    throw new Error("Amount exceeds Solana u64 maximum.");
  }
  return total;
}

/** Exact `bigint`-to-human decimal formatter (zero float precision loss). */
export function formatTokenAmount(atomic: bigint, decimals: number, maxFrac?: number): string {
  const neg = atomic < 0n;
  const abs = neg ? -atomic : atomic;
  if (decimals <= 0) return `${neg ? "-" : ""}${abs.toString()}`;
  const raw = abs.toString().padStart(decimals + 1, "0");
  const whole = raw.slice(0, raw.length - decimals);
  let frac = raw.slice(raw.length - decimals);
  if (maxFrac !== undefined && maxFrac >= 0 && frac.length > maxFrac) {
    frac = frac.slice(0, maxFrac);
  }
  frac = frac.replace(/0+$/, "");
  return `${neg ? "-" : ""}${whole}${frac.length > 0 ? `.${frac}` : ""}`;
}

export interface ParsedMintInfo {
  mint: string;
  tokenProgram: string;
  isToken2022: boolean;
  decimals: number;
  initialized: boolean;
  hasPermanentDelegate: boolean;
  isNonTransferable: boolean;
  defaultFrozen: boolean;
  hasTransferFee: boolean;
  transferFeeBps: number;
  transferFeeMax: bigint;
  /** True iff `TransferFeeConfig` has distinct older/newer fees at `newerEpoch > 0` and no Solana epoch was supplied. */
  transferFeeEpochUnknown: boolean;
  hasTransferHook: boolean;
  transferHookProgram?: string;
  embeddedName?: string;
  embeddedSymbol?: string;
  ataSpace: number;
  unsupportedReason?: string;
  isCardSupported: boolean;
}

function isNonZero32(slice: Uint8Array): boolean {
  for (let i = 0; i < 32 && i < slice.length; i++) {
    if (slice[i] !== 0) return true;
  }
  return false;
}

function sanitizeTokenText(raw: string, maxLen: number): string {
  return stripUnsafeText(raw).trim().slice(0, maxLen);
}

/** Folds a label to the form used to compare it with registry labels: NFKC, upper case, `A-Z0-9` only. */
export function foldTokenLabel(text: string): string {
  return text.normalize("NFKC").toUpperCase().replace(/[^A-Z0-9]/g, "");
}

/** Longest symbol shown for a mint outside the registry; anything longer is replaced by the mint address. */
const MAX_UNVERIFIED_SYMBOL_CHARS = 16;

/** True when every character is printable ASCII: no look-alike letters from other scripts, no combining marks. */
function isPlainAscii(text: string): boolean {
  return /^[\x20-\x7e]*$/.test(text);
}

const REGISTRY_TOKENS = [...WELL_KNOWN_TOKENS_MAINNET, ...WELL_KNOWN_TOKENS_DEVNET];

/** @internal Decimals of a registry token. A mint's decimals never change, so they win over what an RPC reports. */
export function registryDecimals(mint: string | undefined): number | undefined {
  return REGISTRY_TOKENS.find((t) => t.mint === mint)?.decimals;
}

const RESERVED_SYMBOL_TEXT = [...REGISTRY_TOKENS.map((t) => t.symbol), "SOL", "WSOL", "USDC", "USDT"];
const RESERVED_NAME_TEXT = [...REGISTRY_TOKENS.map((t) => t.name), "Wrapped SOL", "USD Coin", "Tether"];
const labelWords = (text: string): string[] => text.split(/[^A-Za-z0-9]+/).filter((w) => w !== "");

/** Every registry symbol and name, folded: a label equal to one of them is reserved. */
const RESERVED_TOKEN_LABELS = [...new Set([...RESERVED_SYMBOL_TEXT, ...RESERVED_NAME_TEXT].map(foldTokenLabel))];
/** Registry symbols, folded: reserved as any single word of a label ("Real USDC", "USDC.e"). */
const RESERVED_TOKEN_SYMBOLS = [...new Set(RESERVED_SYMBOL_TEXT.map(foldTokenLabel))];
/** Registry names of two or more words, folded: reserved as a run of words inside a label ("USD Coin (Official)"). */
const RESERVED_TOKEN_PHRASES = [...new Set(RESERVED_NAME_TEXT.filter((n) => labelWords(n).length >= 2).map(foldTokenLabel))];

/** Characters that pass for a letter of a registry label: "S0L", "U5DC", "So1ana", "WlF" with a small L. */
const PASSES_FOR: Readonly<Record<string, string>> = { "0": "O", "1": "IL", "5": "S", "8": "B", l: "I" };

/** True when `text`, folded or read by its look-alike characters, is one of the folded `labels`. */
function readsLikeOneOf(text: string, labels: readonly string[]): boolean {
  const chars = text.normalize("NFKC").replace(/[^A-Za-z0-9]/g, "");
  // A capital I looks like a small L ("SoIana"), but not like the L of an all-capital label: "SOI" is no "SOL".
  const hasSmallLetters = /[a-z]/.test(chars);
  return labels.some(
    (label) =>
      label.length === chars.length &&
      [...chars].every(
        (c, i) =>
          c.toUpperCase() === label[i] || PASSES_FOR[c]?.includes(label[i]) || (c === "I" && label[i] === "L" && hasSmallLetters),
      ),
  );
}

/**
 * True when a creator-chosen label reuses a registry label, or one that looks like it: whole, as a word (symbols), or as
 * a run of words (names).
 */
function borrowsRegistryLabel(text: string): boolean {
  if (text === "") return false;
  if (readsLikeOneOf(text, RESERVED_TOKEN_LABELS)) return true;
  const words = labelWords(text);
  if (words.some((w) => readsLikeOneOf(w, RESERVED_TOKEN_SYMBOLS))) return true;
  for (let from = 0; from < words.length; from++) {
    let run = words[from];
    for (let to = from + 1; to < words.length; to++) {
      run += words[to];
      if (readsLikeOneOf(run, RESERVED_TOKEN_PHRASES)) return true;
    }
  }
  // "U$DC": a dollar sign is also read as an S. A plain "$" in front of a symbol was ignored above.
  return text.includes("$") && borrowsRegistryLabel(text.replaceAll("$", "S"));
}

/**
 * The symbol and name to SHOW for a mint.
 *
 * A mint in the curated registry gets the registry's label and `verified: true`. Any other mint's
 * symbol and name are text its creator chose, so each is kept only when it cannot be mistaken for a
 * registry token: a label that matches a registry symbol or name, contains a registry symbol as a
 * word or a multi-word registry name as a run of words (ignoring case, spacing and punctuation, and
 * reading 0 as O, 1 as I or L, 5 and $ as S, 8 as B), or that contains anything other than printable ASCII (letters from other scripts and
 * combining marks can look identical to a registry label), is replaced by the shortened mint address.
 * The two are judged one by one: a staked-SOL token called "jupSOL" keeps that symbol although its
 * name, "Jupiter Staked SOL", is not shown. Without a symbol to show, the name is not shown either.
 */
export function resolveTokenLabel(params: {
  mint: string;
  cluster: "mainnet-beta" | "devnet" | "localnet";
  embeddedSymbol?: string;
  embeddedName?: string;
  metaplexSymbol?: string;
  metaplexName?: string;
}): { symbol: string; name: string; verified: boolean } {
  const wk = lookupWellKnownToken(params.mint, params.cluster);
  if (wk) return { symbol: wk.symbol, name: wk.name, verified: true };
  const short = shortMintLabel(params.mint);
  const tidy = (text: string | undefined): string => (text ?? "").replace(/\s+/g, " ").trim();
  const symbolCandidate = tidy(params.embeddedSymbol) || tidy(params.metaplexSymbol);
  const nameCandidate = tidy(params.embeddedName) || tidy(params.metaplexName);
  if (
    borrowsRegistryLabel(symbolCandidate) ||
    symbolCandidate === "" ||
    symbolCandidate.length > MAX_UNVERIFIED_SYMBOL_CHARS ||
    foldTokenLabel(symbolCandidate) === "" ||
    !isPlainAscii(symbolCandidate)
  ) {
    return { symbol: short, name: `Unverified token ${short}`, verified: false };
  }
  const nameIsItsOwn = nameCandidate !== "" && isPlainAscii(nameCandidate) && !borrowsRegistryLabel(nameCandidate);
  return { symbol: symbolCandidate, name: nameIsItsOwn ? nameCandidate : `Token ${short}`, verified: false };
}

/**
 * Pure on-chain parser for Classic SPL & Token-2022 mint accounts.
 * Extracts decimals, Token-2022 extensions (`TransferFeeConfig`, `PermanentDelegate`, `NonTransferable`,
 * `DefaultAccountState`, `TransferHook`, `TokenMetadata`), exact ATA size, and Vault/Card compatibility.
 */
export function parseMintAccountData(
  mint: string,
  owner: string,
  data: Uint8Array,
  currentEpoch?: number | bigint,
): ParsedMintInfo {
  const isToken2022 = owner === TOKEN_2022_PROGRAM_ID;
  if (owner !== SPL_TOKEN_PROGRAM_ID && !isToken2022) {
    return {
      mint,
      tokenProgram: owner,
      isToken2022: false,
      decimals: 0,
      initialized: false,
      hasPermanentDelegate: false,
      isNonTransferable: false,
      defaultFrozen: false,
      hasTransferFee: false,
      transferFeeBps: 0,
      transferFeeMax: 0n,
      transferFeeEpochUnknown: false,
      hasTransferHook: false,
      ataSpace: 165,
      unsupportedReason: `Account is not a Classic SPL or Token-2022 mint (owner: ${shortMintLabel(owner)}).`,
      isCardSupported: false,
    };
  }
  if (data.length < 82) {
    return {
      mint,
      tokenProgram: owner,
      isToken2022,
      decimals: 0,
      initialized: false,
      hasPermanentDelegate: false,
      isNonTransferable: false,
      defaultFrozen: false,
      hasTransferFee: false,
      transferFeeBps: 0,
      transferFeeMax: 0n,
      transferFeeEpochUnknown: false,
      hasTransferHook: false,
      ataSpace: isToken2022 ? 170 : 165,
      unsupportedReason: "Mint account data is truncated.",
      isCardSupported: false,
    };
  }

  const decimals = data[44];
  const initialized = data[45] === 1;
  let hasPermanentDelegate = false;
  let isNonTransferable = false;
  let defaultFrozen = false;
  let hasTransferFee = false;
  let transferFeeBps = 0;
  let transferFeeMax = 0n;
  let transferFeeEpochUnknown = false;
  let hasTransferHook = false;
  let transferHookProgram: string | undefined;
  let embeddedName: string | undefined;
  let embeddedSymbol: string | undefined;
  let unsupportedExtType: number | null = null;
  // Allowlisted safe Mint-only Token-2022 extensions (`program/src/helpers.rs`):
  // 1=TransferFeeConfig, 18=MetadataPointer, 19=TokenMetadata, 20=GroupPointer, 21=TokenGroup, 22=GroupMemberPointer, 23=TokenGroupMember.
  const ALLOWED_T22_EXTS = new Set([1, 18, 19, 20, 21, 22, 23]);

  if (isToken2022 && data.length > 166 && data[165] === 1) {
    const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const td = new TextDecoder();
    let off = 166;
    while (off + 4 <= data.length) {
      const extType = dv.getUint16(off, true);
      const extLen = dv.getUint16(off + 2, true);
      const valStart = off + 4;
      const valEnd = valStart + extLen;
      if (extType === 0 && extLen === 0) break;
      if (valEnd > data.length) break;
      if (!ALLOWED_T22_EXTS.has(extType) && unsupportedExtType === null) {
        unsupportedExtType = extType;
      }

      if (extType === T22_EXT_PERMANENT_DELEGATE && extLen >= 32) {
        if (isNonZero32(data.subarray(valStart, valStart + 32))) hasPermanentDelegate = true;
      } else if (extType === T22_EXT_NON_TRANSFERABLE) {
        isNonTransferable = true;
      } else if (extType === T22_EXT_DEFAULT_ACCOUNT_STATE && extLen >= 1) {
        if (data[valStart] === 2) defaultFrozen = true;
      } else if (extType === T22_EXT_TRANSFER_HOOK && extLen >= 64) {
        const progBytes = data.subarray(valStart + 32, valStart + 64);
        if (isNonZero32(progBytes)) {
          hasTransferHook = true;
          transferHookProgram = base58Encode(progBytes);
        }
      } else if (extType === T22_EXT_TRANSFER_FEE_CONFIG && extLen >= 108) {
        hasTransferFee = true;
        const olderMax = dv.getBigUint64(valStart + 80, true);
        const olderBps = dv.getUint16(valStart + 88, true);
        const newerEpoch = dv.getBigUint64(valStart + 90, true);
        const newerMax = dv.getBigUint64(valStart + 98, true);
        const newerBps = dv.getUint16(valStart + 106, true);
        const hasScheduledChange = (olderBps !== newerBps || olderMax !== newerMax) && newerEpoch > 0n;
        const validEpoch =
          typeof currentEpoch === "bigint"
            ? currentEpoch >= 0n
            : typeof currentEpoch === "number" && Number.isInteger(currentEpoch) && currentEpoch >= 0;
        if (validEpoch) {
          const ep = typeof currentEpoch === "bigint" ? currentEpoch : BigInt(currentEpoch!);
          if (ep < newerEpoch) {
            transferFeeBps = olderBps;
            transferFeeMax = olderMax;
          } else {
            transferFeeBps = newerBps;
            transferFeeMax = newerMax;
          }
          transferFeeEpochUnknown = false;
        } else if (!hasScheduledChange) {
          // Either older === newer (epoch-independent) or newerEpoch === 0 (active at every Solana epoch >= 0).
          transferFeeBps = newerBps;
          transferFeeMax = newerMax;
          transferFeeEpochUnknown = false;
        } else {
          // Distinct older vs newer transfer fee scheduled at newerEpoch > 0, and currentEpoch is unknown:
          // NEVER silently assume the future newer_transfer_fee is active; mark unknown so RPC callers fail closed!
          transferFeeBps = olderBps;
          transferFeeMax = olderMax;
          transferFeeEpochUnknown = true;
        }
      } else if (extType === T22_EXT_TOKEN_METADATA && extLen >= 72) {
        // Layout: 32B updateAuthority, 32B mint, u32 nameLen + name, u32 symbolLen + symbol, u32 uriLen + uri
        let p = valStart + 64;
        if (p + 4 <= valEnd) {
          const nameLen = dv.getUint32(p, true);
          p += 4;
          if (p + nameLen <= valEnd && nameLen <= 128) {
            embeddedName = sanitizeTokenText(td.decode(data.subarray(p, p + nameLen)), 32);
            p += nameLen;
            if (p + 4 <= valEnd) {
              const symLen = dv.getUint32(p, true);
              p += 4;
              if (p + symLen <= valEnd && symLen <= 32) {
                embeddedSymbol = sanitizeTokenText(td.decode(data.subarray(p, p + symLen)), 12);
              }
            }
          }
        }
      }
      off = valEnd;
    }
  }

  const ataSpace = isToken2022 ? 170 + (hasTransferFee ? 12 : 0) + (hasTransferHook ? 5 : 0) : 165;

  let unsupportedReason: string | undefined;
  if (!initialized) {
    unsupportedReason = "Mint account is not initialized.";
  } else if (hasPermanentDelegate) {
    unsupportedReason =
      "Can't be shielded: its issuer holds permanent delegate authority (can move tokens out of any account). It stays safely in your wallet.";
  } else if (isNonTransferable) {
    unsupportedReason = "Can't be shielded: this token is non-transferable (soulbound).";
  } else if (defaultFrozen) {
    unsupportedReason = "Can't be shielded: new token accounts for this mint initialize as frozen by default.";
  } else if (hasTransferHook) {
    unsupportedReason = "Can't be shielded: this Token-2022 mint enforces an external TransferHook extension.";
  } else if (unsupportedExtType !== null) {
    unsupportedReason = `Can't be shielded: Token-2022 extension type ${unsupportedExtType} is outside the on-chain allowlist (TransferFeeConfig, MetadataPointer, TokenMetadata, GroupPointer, TokenGroup, GroupMemberPointer, TokenGroupMember).`;
  }

  return {
    mint,
    tokenProgram: owner,
    isToken2022,
    decimals,
    initialized,
    hasPermanentDelegate,
    isNonTransferable,
    defaultFrozen,
    hasTransferFee,
    transferFeeBps,
    transferFeeMax,
    transferFeeEpochUnknown,
    hasTransferHook,
    transferHookProgram,
    embeddedName: embeddedName || undefined,
    embeddedSymbol: embeddedSymbol || undefined,
    ataSpace,
    unsupportedReason,
    isCardSupported: !unsupportedReason,
  };
}

/** Exact SPL Token-2022 ceiling transfer fee calculation (`ceil(gross * bps / 10_000)`, capped at `maxFee`; `maxFee === 0n` caps fee to `0n`). */
export function computeToken2022TransferFee(gross: bigint, feeBps: number, maxFee?: bigint): bigint {
  if (gross <= 0n || feeBps <= 0) return 0n;
  if (maxFee !== undefined && maxFee <= 0n) return 0n;
  const bps = BigInt(Math.min(10_000, Math.max(0, feeBps)));
  if (bps === 10_000n) return maxFee !== undefined && gross > maxFee ? maxFee : gross;
  const raw = (gross * bps + 9_999n) / 10_000n;
  return maxFee !== undefined && raw > maxFee ? maxFee : raw;
}

/**
 * Minimum gross input required so the recipient receives at least `desiredNet` after a Token-2022 transfer fee.
 * Throws when no amount a token account can hold does that, as with a mint that takes 100%.
 */
export function computeGrossForToken2022Net(desiredNet: bigint, feeBps: number, maxFee?: bigint): bigint {
  const gross = grossForNet(desiredNet, feeBps, maxFee);
  if (gross === null || gross > U64_MAX) {
    throw new RangeError(`No transfer of this mint delivers ${desiredNet} after its transfer fee`);
  }
  return gross;
}

function grossForNet(desiredNet: bigint, feeBps: number, maxFee?: bigint): bigint | null {
  if (desiredNet <= 0n || feeBps <= 0) return desiredNet;
  if (maxFee !== undefined && maxFee <= 0n) return desiredNet;
  if (feeBps >= 10_000) {
    return maxFee === undefined ? null : desiredNet + maxFee;
  }
  const bps = BigInt(feeBps);
  const denom = 10_000n - bps;
  let gross = (desiredNet * 10_000n + denom - 1n) / denom;
  if (maxFee !== undefined && gross - desiredNet > maxFee) gross = desiredNet + maxFee;
  while (gross - computeToken2022TransferFee(gross, feeBps, maxFee) < desiredNet) gross += 1n;
  return gross;
}

/** Derives the canonical Metaplex Token Metadata PDA for any SPL mint (zero external APIs). */
export function deriveMetaplexMetadataPda(mint: string): string {
  const metaProgBytes = base58Decode(METAPLEX_METADATA_PROGRAM_ID);
  return findProgramAddress([utf8("metadata"), metaProgBytes, base58Decode(mint)], METAPLEX_METADATA_PROGRAM_ID)
    .address;
}

/** Parses on-chain Metaplex Token Metadata account (`name` & `symbol` only — never fetches external URIs!). */
export function parseMetaplexMetadataAccount(data: Uint8Array): { name?: string; symbol?: string } | null {
  // Layout: [0]=key(4), [1..33]=updateAuth, [33..65]=mint, [65..69]=u32 nameLen + name, u32 symLen + sym
  if (data.length < 73 || data[0] !== 4) return null;
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const td = new TextDecoder();
  let off = 65;
  const nameLen = dv.getUint32(off, true);
  off += 4;
  if (nameLen > 128 || off + nameLen + 4 > data.length) return null;
  const name = sanitizeTokenText(td.decode(data.subarray(off, off + nameLen)), 32);
  off += nameLen;
  const symLen = dv.getUint32(off, true);
  off += 4;
  if (symLen > 32 || off + symLen > data.length) return null;
  const symbol = sanitizeTokenText(td.decode(data.subarray(off, off + symLen)), 12);
  return { name: name || undefined, symbol: symbol || undefined };
}
