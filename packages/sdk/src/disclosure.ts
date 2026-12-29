/**
 * Mode 1 Portable Payment Receipt (`audren-receipt/v2`) &
 * Mode 3 Post-Quantum ZK Threshold Balance Proof (`audren-balance-proof/v2`).
 *
 * Matches `crates/audren-client/src/disclosure.rs` byte-for-byte!
 */

import {
  ADDRESS_PAYLOAD_VERSION,
  DEFAULT_PROGRAM_ID,
  HRP_TX_VIEW,
  INV_REF_LEN,
  LEAF_PAGE_CAP,
  LEAF_PAGE_HDR,
  LEAF_PAGE_SIZE,
  MAGIC,
  MASP_POOL_SIZE,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  SYSVAR_CLOCK_ID,
  SYSVAR_OWNER_ID,
  TX_VIEW_FLAGS,
  WSOL_MINT,
  type ProofSuiteId,
} from "./constants.js";
import {
  decodeBech32m,
  decodeCompactAddress,
  decodeFullAddress,
  encodeBech32m,
} from "./address.js";
import {
  base58Decode,
  base58Encode,
  bytesEqual,
  bytesToHex,
  deriveAssetId,
  hexToBytes,
  isByteArray,
  isPubkeyString,
  isTxSignature,
  parseU64Decimal,
  imtShardPda,
  leafPagePda,
  maspPoolPda,
  pubkeyBytes,
  sha256Slices,
  stealthDirPda,
  U64_MAX,
  utf8,
} from "./pda.js";
import {
  assetIdToBytes,
  digestFromBytes,
  digestToBytes,
  hashNoteU64,
  type AssetIdKb,
  type DigestKb,
} from "./poseidon2.js";
import { remoteErrorText } from "./http.js";
import type { AudrenWasmProver } from "./prover-entry.js";
import {
  assetMintProblem,
  assetVaultAddresses,
  buildFullBasePos,
  computeForestSnapshotHash,
  parseAssetVaultAccounts,
  parseImtShard,
  parseMaspPool,
  parseStealthDir,
  readAssetVaults,
  verifyImtNonMembershipBytes,
  type AssetVaultMint,
  type AudrenInputWitness,
  type AudrenLedgerState,
  type GmaRpcAccountReader,
  type ImtClient,
  type ParsedAssetVault,
} from "./trees.js";
import { decodeInvRefUtf8, normalizeInvRef } from "./xwing.js";
import {
  formatTokenAmount,
  lookupWellKnownToken,
  parseMintAccountData,
  resolveTokenLabel,
  shortMintLabel,
} from "./tokens.js";

export const PAYMENT_RECEIPT_VERSION = "audren-receipt/v2" as const;
export const SELECTIVE_DISCLOSURE_BUNDLE_VERSION = "audren-disclosure-bundle/v1" as const;
export const MAX_DISCLOSURE_BUNDLE_RECEIPTS = 256;
export const PROOF_ENVELOPE_VERSION = "audren-proof-envelope/v2" as const;
export const MAX_PROOF_ENVELOPE_BYTES = 256 * 1024;

// =============================================================================
// Mode 1: Portable Payment Receipt (`0` Solana TXs — SURVIVES SPENDING!)
// =============================================================================

export interface PaymentReceiptEnvelope {
  version: typeof PAYMENT_RECEIPT_VERSION;
  cluster: string;
  programId: string;
  epoch: number;
  globalPos: number;
  mint: string;
  assetIdHex: string;
  amountAtomic: string;
  ownerPkHex: string;
  rhoHex: string;
  commitmentHex: string;
  invRefHex?: string;
  txSignature?: string;
  createdAtMs: number;
}

export function createPaymentReceipt(params: {
  cluster?: string;
  programId?: string;
  epoch?: number;
  globalPos: number;
  mint: string;
  amount: bigint;
  ownerPk: DigestKb;
  rho: DigestKb;
  invRef?: Uint8Array | string;
  txSignature?: string;
  nowMs?: number;
}): PaymentReceiptEnvelope {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const assetId = deriveAssetId(params.mint);
  const cm = hashNoteU64(params.ownerPk, params.rho, params.amount, assetId);
  const normInv = params.invRef !== undefined ? normalizeInvRef(params.invRef) : undefined;
  return {
    version: PAYMENT_RECEIPT_VERSION,
    cluster: params.cluster ?? "mainnet-beta",
    programId: pid,
    epoch: params.epoch ?? 0,
    globalPos: params.globalPos,
    mint: params.mint,
    assetIdHex: bytesToHex(assetIdToBytes(assetId)),
    amountAtomic: params.amount.toString(),
    ownerPkHex: bytesToHex(digestToBytes(params.ownerPk)),
    rhoHex: bytesToHex(digestToBytes(params.rho)),
    commitmentHex: bytesToHex(digestToBytes(cm)),
    ...(normInv && normInv.some((b) => b !== 0) ? { invRefHex: bytesToHex(normInv) } : {}),
    txSignature: params.txSignature,
    createdAtMs: params.nowMs ?? Date.now(),
  };
}

const RECEIPT_KEYS: ReadonlySet<string> = new Set([
  "version",
  "cluster",
  "programId",
  "epoch",
  "globalPos",
  "mint",
  "assetIdHex",
  "amountAtomic",
  "ownerPkHex",
  "rhoHex",
  "commitmentHex",
  "invRefHex",
  "txSignature",
  "createdAtMs",
]);
const HEX64 = /^[0-9a-fA-F]{64}$/;

const isU32 = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 0xffff_ffff;

export interface ReceiptExpectations {
  expectedMint?: string;
  expectedMinAmount?: bigint;
  expectedCluster?: string;
  expectedProgramId?: string;
}

/**
 * Checks that a receipt is well-formed, carries no fields beyond the defined envelope, meets the
 * caller's expectations and that its commitment is the hash of its own (owner, rho, amount, asset).
 * This says NOTHING about Solana: a receipt for a note that was never created passes it.
 */
function checkReceiptPreimage(
  receipt: PaymentReceiptEnvelope,
  expect?: ReceiptExpectations,
): { ok: true; cmBytes: Uint8Array } | { ok: false; reason: string } {
  if (!receipt || typeof receipt !== "object" || receipt.version !== PAYMENT_RECEIPT_VERSION) {
    return { ok: false, reason: "Unsupported receipt version" };
  }
  for (const key of Object.keys(receipt)) {
    if (!RECEIPT_KEYS.has(key)) return { ok: false, reason: `Receipt carries an unknown field "${key.slice(0, 32)}"` };
  }
  if (
    typeof receipt.cluster !== "string" ||
    !isPubkeyString(receipt.programId) ||
    !isPubkeyString(receipt.mint) ||
    typeof receipt.assetIdHex !== "string" ||
    typeof receipt.ownerPkHex !== "string" ||
    typeof receipt.rhoHex !== "string" ||
    typeof receipt.commitmentHex !== "string" ||
    !HEX64.test(receipt.ownerPkHex) ||
    !HEX64.test(receipt.rhoHex) ||
    !HEX64.test(receipt.commitmentHex) ||
    !/^[0-9a-fA-F]{1,64}$/.test(receipt.assetIdHex)
  ) {
    return { ok: false, reason: "Malformed receipt fields" };
  }
  if (
    !isU32(receipt.epoch) ||
    !isU32(receipt.globalPos) ||
    receipt.cluster.length > 32 ||
    (receipt.createdAtMs !== undefined && (typeof receipt.createdAtMs !== "number" || !Number.isFinite(receipt.createdAtMs))) ||
    (receipt.txSignature !== undefined && !isTxSignature(receipt.txSignature)) ||
    (receipt.invRefHex !== undefined && (typeof receipt.invRefHex !== "string" || !/^(?:[0-9a-fA-F]{2}){0,64}$/.test(receipt.invRefHex)))
  ) {
    return { ok: false, reason: "Malformed receipt fields" };
  }
  if (expect?.expectedCluster && receipt.cluster !== expect.expectedCluster) {
    return { ok: false, reason: "Cluster mismatch" };
  }
  if (expect?.expectedProgramId && receipt.programId !== expect.expectedProgramId) {
    return { ok: false, reason: "Program ID mismatch" };
  }
  if (expect?.expectedMint && receipt.mint !== expect.expectedMint) {
    return { ok: false, reason: "Mint mismatch" };
  }
  const amount = parseU64Decimal(receipt.amountAtomic);
  if (amount === null) return { ok: false, reason: "Invalid receipt amount" };
  if (amount <= 0n) return { ok: false, reason: "Amount must be within 1..=u64::MAX" };
  if (expect?.expectedMinAmount !== undefined && amount < expect.expectedMinAmount) {
    return { ok: false, reason: "Receipt amount below minimum" };
  }
  let cmBytes: Uint8Array;
  try {
    const pk = digestFromBytes(hexToBytes(receipt.ownerPkHex));
    const rho = digestFromBytes(hexToBytes(receipt.rhoHex));
    if (!pk || !rho) return { ok: false, reason: "Invalid KoalaBear digest" };
    const assetId = deriveAssetId(receipt.mint);
    if (bytesToHex(assetIdToBytes(assetId)) !== receipt.assetIdHex.toLowerCase()) {
      return { ok: false, reason: "Asset ID does not match mint" };
    }
    cmBytes = digestToBytes(hashNoteU64(pk, rho, amount, assetId));
  } catch (err) {
    return { ok: false, reason: `Malformed receipt encoding: ${err instanceof Error ? err.message : String(err)}` };
  }
  if (bytesToHex(cmBytes) !== receipt.commitmentHex.toLowerCase()) {
    return { ok: false, reason: "Commitment preimage mismatch" };
  }
  return { ok: true, cmBytes };
}

/**
 * Verifies a payment receipt against Solana state the CALLER obtained: either a ledger synced and
 * verified from an RPC (`trust.ledger`) or the commitment read from the on-chain `LeafPage` slot
 * (`trust.onChainLeafCm`). One of the two is required — without an on-chain anchor a receipt proves
 * nothing, so the result is `ok: false`.
 *
 * `trust.assetVaults` is required too: the commitment names the token only by a 62-bit id, and the
 * on-chain `AssetVault` of the receipt's mint (`readAssetVaults`) is what shows that the note holds
 * that mint and not a worthless one with the same id. `verifyPaymentReceiptOnChain` reads all of this itself.
 *
 * `invRefHex`, `txSignature` and `createdAtMs` are sender-supplied annotations. They are not part of
 * the commitment and are NOT verified by this function.
 */
export function verifyPaymentReceipt(
  receipt: PaymentReceiptEnvelope,
  trust: ReceiptExpectations & {
    ledger?: AudrenLedgerState;
    onChainLeafCm?: Uint8Array;
    assetVaults?: readonly AssetVaultMint[];
  },
): { ok: boolean; survivedSpend: boolean; reason?: string } {
  const anchored = checkReceiptAnchor(receipt, trust);
  if (!anchored.ok) return anchored;
  const problem = assetMintProblem(trust.assetVaults, receipt.epoch, receipt.mint);
  return problem ? { ok: false, survivedSpend: false, reason: problem } : anchored;
}

/** Whether the receipt's commitment is on-chain. Says nothing yet about which mint its asset id stands for. */
function checkReceiptAnchor(
  receipt: PaymentReceiptEnvelope,
  trust: ReceiptExpectations & { ledger?: AudrenLedgerState; onChainLeafCm?: Uint8Array },
): { ok: boolean; survivedSpend: boolean; reason?: string } {
  const pre = checkReceiptPreimage(receipt, trust);
  if (!pre.ok) return { ok: false, survivedSpend: false, reason: pre.reason };
  if (trust?.ledger) {
    if (receipt.epoch !== trust.ledger.epoch) {
      return { ok: false, survivedSpend: false, reason: "Epoch mismatch against ledger" };
    }
    const leaf = trust.ledger.leaves[receipt.globalPos];
    if (!leaf || !bytesEqual(digestToBytes(leaf), pre.cmBytes)) {
      return { ok: false, survivedSpend: false, reason: "Commitment not found at globalPos in verified LeafPage" };
    }
    return { ok: true, survivedSpend: true };
  }
  if (trust?.onChainLeafCm) {
    if (!bytesEqual(trust.onChainLeafCm, pre.cmBytes)) {
      return { ok: false, survivedSpend: false, reason: "Commitment does not match on-chain leaf" };
    }
    return { ok: true, survivedSpend: true };
  }
  return {
    ok: false,
    survivedSpend: false,
    reason: "No on-chain anchor supplied: pass a verified ledger or the on-chain LeafPage commitment.",
  };
}

// =============================================================================
// Scoped Single-Transaction View Key (`audtx1…`, BIP-350 Bech32m)
// Proves 1 specific payment on Solana without showing the balance; names the vault's `ownerPk`
// =============================================================================

const TX_VIEW_BASE_LEN = 114;

function clusterToCode(cluster: string): number {
  const norm = cluster.trim().toLowerCase();
  if (norm === "mainnet-beta" || norm === "mainnet") return 0;
  if (norm === "devnet") return 1;
  if (norm === "localnet" || norm === "localhost") return 2;
  throw new RangeError(`Unsupported cluster for audtx1 key: ${cluster}`);
}

function codeToCluster(code: number): string | null {
  if (code === 0) return "mainnet-beta";
  if (code === 1) return "devnet";
  if (code === 2) return "localnet";
  return null;
}

/**
 * Encode a Mode 1 `PaymentReceiptEnvelope` into a compact, pasteable BIP-350 Bech32m
 * **Scoped Single-Transaction View Key (`audtx1…`)** (195 to 366 characters, depending on the optional fields).
 *
 * Security boundary: contains ONLY `(cluster, epoch, globalPos, amount, mint, ownerPk, rho, [invRef, txSignature, programId])`
 * — NEVER `spendSk` and NEVER `nk`. An auditor with `audtx1…` can verify this exact single payment directly against
 * Solana's `LeafPage` PDA. It does not learn the balance, the vault's private payments, or when the note is spent.
 *
 * The key does carry `ownerPk`, which stays the same for the whole vault. Public deposits (`0x03`) publish it with their
 * amount, and every other receipt of the vault names it too, so the holder can tell that those belong to the same vault.
 */
export function encodeTxViewKey(receipt: PaymentReceiptEnvelope): string {
  if (!receipt || receipt.version !== PAYMENT_RECEIPT_VERSION) {
    throw new RangeError("Expected a valid PaymentReceiptEnvelope (audren-receipt/v2)");
  }
  if (!isU32(receipt.epoch)) {
    throw new RangeError("epoch must be a uint32");
  }
  if (!isU32(receipt.globalPos)) {
    throw new RangeError("globalPos must be a uint32");
  }
  const amount = BigInt(receipt.amountAtomic);
  if (amount <= 0n || amount > U64_MAX) {
    throw new RangeError("amountAtomic must be within 1..=u64::MAX");
  }
  const mintBytes = receipt.mint === SYSTEM_PROGRAM_ID ? new Uint8Array(32) : pubkeyBytes(receipt.mint);
  const ownerBytes = hexToBytes(receipt.ownerPkHex);
  const rhoBytes = hexToBytes(receipt.rhoHex);
  if (ownerBytes.length !== 32 || !digestFromBytes(ownerBytes)) {
    throw new RangeError("ownerPkHex must be a canonical 32-byte KoalaBear digest");
  }
  if (rhoBytes.length !== 32 || !digestFromBytes(rhoBytes)) {
    throw new RangeError("rhoHex must be a canonical 32-byte KoalaBear digest");
  }

  let flags = clusterToCode(receipt.cluster);
  let invBytes: Uint8Array | null = null;
  if (receipt.invRefHex) {
    const rawInv = hexToBytes(receipt.invRefHex);
    if (rawInv.length !== INV_REF_LEN) throw new RangeError(`invRefHex must be ${INV_REF_LEN} bytes`);
    if (rawInv.some((b) => b !== 0)) {
      invBytes = rawInv;
      flags |= TX_VIEW_FLAGS.HAS_INV_REF;
    }
  }

  let sigBytes: Uint8Array | null = null;
  if (receipt.txSignature && receipt.txSignature.trim().length > 0) {
    const rawSig = base58Decode(receipt.txSignature.trim());
    if (rawSig.length !== 64) throw new RangeError("txSignature must decode to 64 bytes");
    sigBytes = rawSig;
    flags |= TX_VIEW_FLAGS.HAS_TX_SIG;
  }

  let customPidBytes: Uint8Array | null = null;
  const pid = receipt.programId || DEFAULT_PROGRAM_ID;
  if (pid !== DEFAULT_PROGRAM_ID) {
    customPidBytes = pubkeyBytes(pid);
    flags |= TX_VIEW_FLAGS.HAS_CUSTOM_PID;
  }

  const totalLen =
    TX_VIEW_BASE_LEN + (invBytes ? INV_REF_LEN : 0) + (sigBytes ? 64 : 0) + (customPidBytes ? 32 : 0);
  const buf = new Uint8Array(totalLen);
  const dv = new DataView(buf.buffer);
  buf[0] = ADDRESS_PAYLOAD_VERSION;
  buf[1] = flags;
  dv.setUint32(2, receipt.epoch >>> 0, true);
  dv.setUint32(6, receipt.globalPos >>> 0, true);
  dv.setBigUint64(10, amount, true);
  buf.set(mintBytes, 18);
  buf.set(ownerBytes, 50);
  buf.set(rhoBytes, 82);
  let off = TX_VIEW_BASE_LEN;
  if (invBytes) {
    buf.set(invBytes, off);
    off += INV_REF_LEN;
  }
  if (sigBytes) {
    buf.set(sigBytes, off);
    off += 64;
  }
  if (customPidBytes) {
    buf.set(customPidBytes, off);
  }
  return encodeBech32m(HRP_TX_VIEW, buf);
}

/**
 * Extract a bare `audtx1…` Scoped Single-Transaction View Key from either a raw key string
 * or a shareable URL (`https://audren.xyz/demo/?mode=permissions#verify=audtx1…` or `?verify=audtx1…`).
 */
export function extractTxViewKeyFromUrl(input: string): string | null {
  const s = input.trim();
  if (!s) return null;
  // Preserve original casing so `decodeBech32m` enforces BIP-173/350 mixed-case rejection (parity with Rust!).
  if (/^audtx1[0-9a-zA-Z]+$/.test(s)) return s;
  const hashMatch = s.match(/(?:#|&|\?)verify=(audtx1[0-9a-zA-Z]+)/i);
  if (hashMatch?.[1]) return hashMatch[1];
  const inlineMatch = s.match(/\b(audtx1[0-9a-zA-Z]{160,})\b/i);
  if (inlineMatch?.[1]) return inlineMatch[1];
  return null;
}

/**
 * Decode an `audtx1…` Scoped Single-Transaction View Key (or shareable `#verify=audtx1…` URL) back into a
 * complete `PaymentReceiptEnvelope` with freshly recomputed Poseidon2 commitment & assetId.
 */
export function decodeTxViewKey(keyOrUrl: string): PaymentReceiptEnvelope | null {
  const bare = extractTxViewKeyFromUrl(keyOrUrl);
  if (!bare) return null;
  const dec = decodeBech32m(bare);
  if (!dec || dec.hrp !== HRP_TX_VIEW || dec.payload.length < TX_VIEW_BASE_LEN) return null;
  const p = dec.payload;
  if (p[0] !== ADDRESS_PAYLOAD_VERSION) return null;
  const flags = p[1];
  if ((flags & 0xe0) !== 0) return null; // Fail closed on unknown reserved bits!
  const cluster = codeToCluster(flags & TX_VIEW_FLAGS.CLUSTER_MASK);
  if (!cluster) return null;
  const hasInv = (flags & TX_VIEW_FLAGS.HAS_INV_REF) !== 0;
  const hasSig = (flags & TX_VIEW_FLAGS.HAS_TX_SIG) !== 0;
  const hasCustomPid = (flags & TX_VIEW_FLAGS.HAS_CUSTOM_PID) !== 0;
  const expectedLen =
    TX_VIEW_BASE_LEN + (hasInv ? INV_REF_LEN : 0) + (hasSig ? 64 : 0) + (hasCustomPid ? 32 : 0);
  if (p.length !== expectedLen) return null;

  const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
  const epoch = dv.getUint32(2, true);
  const globalPos = dv.getUint32(6, true);
  const amount = dv.getBigUint64(10, true);
  if (amount <= 0n) return null;

  const mintBytes = p.subarray(18, 50);
  const ownerBytes = p.subarray(50, 82);
  const rhoBytes = p.subarray(82, 114);
  const ownerPk = digestFromBytes(ownerBytes);
  const rho = digestFromBytes(rhoBytes);
  if (!ownerPk || !rho) return null;

  let off = TX_VIEW_BASE_LEN;
  let invRefHex: string | undefined;
  if (hasInv) {
    const rawInv = p.subarray(off, off + INV_REF_LEN);
    if (rawInv.every((b) => b === 0)) return null; // Non-canonical: HAS_INV_REF set on all-zero reference
    invRefHex = bytesToHex(rawInv);
    off += INV_REF_LEN;
  }
  let txSignature: string | undefined;
  if (hasSig) {
    txSignature = base58Encode(p.subarray(off, off + 64));
    off += 64;
  }
  let programId = DEFAULT_PROGRAM_ID;
  if (hasCustomPid) {
    programId = base58Encode(p.subarray(off, off + 32));
    if (programId === DEFAULT_PROGRAM_ID) return null; // Non-canonical: HAS_CUSTOM_PID set for DEFAULT_PROGRAM_ID
  }

  const isSol = mintBytes.every((b) => b === 0);
  const mint = isSol ? SYSTEM_PROGRAM_ID : base58Encode(mintBytes);
  const assetId = deriveAssetId(mintBytes);
  const cm = hashNoteU64(ownerPk, rho, amount, assetId);

  return {
    version: PAYMENT_RECEIPT_VERSION,
    cluster,
    programId,
    epoch,
    globalPos,
    mint,
    assetIdHex: bytesToHex(assetIdToBytes(assetId)),
    amountAtomic: amount.toString(),
    ownerPkHex: bytesToHex(ownerBytes),
    rhoHex: bytesToHex(rhoBytes),
    commitmentHex: bytesToHex(digestToBytes(cm)),
    ...(invRefHex ? { invRefHex } : {}),
    ...(txSignature ? { txSignature } : {}),
    createdAtMs: 0,
  };
}

export interface OnChainReceiptVerification {
  ok: boolean;
  reason?: string;
  receipt?: PaymentReceiptEnvelope;
  txViewKey?: string;
  leafPageAddress?: string;
  leafPageId?: number;
  localSlot?: number;
  isNativeSol?: boolean;
  isWrappedSol?: boolean;
  symbol?: string;
  /** Native SOL, WSOL or a registry token whose on-chain mint agrees with the registry. `false` for unverified custom mints. */
  verifiedToken?: boolean;
  /** `false` when Solana RPC mint metadata could not be fetched (never guesses 6 decimals!). */
  metadataAvailable?: boolean;
  metadataWarning?: string;
  decimals?: number;
  formattedAmount?: string;
  invRefUtf8?: string;
  /** Explicitly signals whether `expectedRecipientAddress` was checked (`false` means note owner was NOT verified!). */
  recipientChecked: boolean;
  recipientMatches?: boolean;
  recipientCheckError?: string;
  survivedSpend: boolean;
}

/**
 * The owner key behind a recipient, and its encryption key where the address or its `StealthDir` entry states one.
 * `needEncryptionKey` also looks up the entry an `aud1…` address points to, and fails when that cannot be read.
 *
 * @internal
 */
export async function resolveExpectedRecipient(
  expectedRecipientAddress: string,
  programId: string,
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo">,
  commitment: string,
  needEncryptionKey = false,
): Promise<{ ok: true; ownerPkHex: string; xwingPk?: Uint8Array } | { ok: false; error: string }> {
  const trimmed = expectedRecipientAddress.trim();
  const full = decodeFullAddress(trimmed);
  if (full) return { ok: true, ownerPkHex: bytesToHex(full.spendPk), xwingPk: full.xwingPk };
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) return { ok: true, ownerPkHex: trimmed.toLowerCase() };
  const compact = decodeCompactAddress(trimmed);
  if (compact && !needEncryptionKey) return { ok: true, ownerPkHex: bytesToHex(compact.spendPk) };
  if (!compact && !isPubkeyString(trimmed)) {
    return { ok: false, error: "Expected recipient must be an aud1…, audpq1…, registered Solana address, or 64-hex ownerPk" };
  }
  const solanaAddress = compact ? base58Encode(compact.kemId) : trimmed;
  try {
    const dirAcc = await rpc.getAccountInfo(stealthDirPda(programId, solanaAddress).address, commitment);
    if (!dirAcc || dirAcc.owner !== programId) {
      return { ok: false, error: `No registered Audren StealthDir found for Solana address ${solanaAddress}` };
    }
    const dir = parseStealthDir(dirAcc.data);
    const ownerPkHex = bytesToHex(digestToBytes(dir.ownerPk));
    if (compact && bytesToHex(compact.spendPk) !== ownerPkHex) {
      return { ok: false, error: `The Audren StealthDir of Solana address ${solanaAddress} now names another vault than this aud1… address` };
    }
    return { ok: true, ownerPkHex, xwingPk: dir.xwingPk };
  } catch (err) {
    return { ok: false, error: `Could not read the Audren StealthDir of Solana address ${solanaAddress}: ${remoteErrorText(err)}` };
  }
}

interface ResolvedMintDisplayMeta {
  isNativeSol: boolean;
  isWrappedSol: boolean;
  symbol: string;
  decimals?: number;
  verifiedToken: boolean;
  metadataAvailable: boolean;
  metadataWarning?: string;
}

function formatAuditAmount(atomic: bigint, decimals: number | undefined): string {
  if (decimals === undefined) {
    return `${atomic.toString()} atomic units`;
  }
  // Full precision (zero fractional truncation in audit reports!)
  return formatTokenAmount(atomic, decimals, decimals);
}

async function resolveMintDisplayMeta(
  mint: string,
  cluster: string,
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo">,
  commitment: string,
): Promise<ResolvedMintDisplayMeta> {
  if (mint === SYSTEM_PROGRAM_ID) {
    return {
      isNativeSol: true,
      isWrappedSol: false,
      symbol: "SOL",
      decimals: 9,
      verifiedToken: true,
      metadataAvailable: true,
    };
  }
  if (mint === WSOL_MINT) {
    return {
      isNativeSol: false,
      isWrappedSol: true,
      symbol: "WSOL",
      decimals: 9,
      verifiedToken: true,
      metadataAvailable: true,
    };
  }
  const wk = lookupWellKnownToken(mint, cluster === "devnet" ? "devnet" : "mainnet-beta");
  const isTrustedRegistry = Boolean(wk?.verified);
  let onChainDecimals: number | undefined;
  let onChainTokenProgram: string | undefined;
  let embeddedSymbol: string | undefined;
  try {
    const acc = await rpc.getAccountInfo(mint, commitment);
    if (acc && acc.data.length >= 82) {
      const parsed = parseMintAccountData(mint, acc.owner, acc.data);
      onChainDecimals = parsed.decimals;
      onChainTokenProgram = acc.owner;
      embeddedSymbol = parsed.embeddedSymbol;
    }
  } catch {
    // Do NOT silently guess decimals when RPC lookup fails!
  }

  if (isTrustedRegistry && wk) {
    // A mint's decimals and token program never change, so an answer that differs from the registry is a wrong answer.
    const agrees =
      onChainDecimals === undefined || (onChainDecimals === wk.decimals && onChainTokenProgram === wk.tokenProgram);
    return {
      isNativeSol: false,
      isWrappedSol: false,
      symbol: wk.symbol,
      decimals: wk.decimals,
      verifiedToken: agrees,
      metadataAvailable: true,
      ...(agrees
        ? {}
        : {
            metadataWarning:
              `The RPC describes ${wk.symbol} (${mint}) with other decimals or another token program than the token registry. ` +
              "The amount shown uses the registry's decimals; check it against another RPC before you rely on it.",
          }),
    };
  }

  if (onChainDecimals !== undefined) {
    return {
      isNativeSol: false,
      isWrappedSol: false,
      symbol: resolveTokenLabel({ mint, cluster: cluster === "devnet" ? "devnet" : "mainnet-beta", embeddedSymbol }).symbol,
      decimals: onChainDecimals,
      verifiedToken: false,
      metadataAvailable: true,
      metadataWarning: embeddedSymbol
        ? `Unverified token metadata ("${embeddedSymbol}") — confirm the full mint address (${mint}) before trusting this symbol.`
        : `Unverified custom token — confirm the full mint address (${mint}).`,
    };
  }

  return {
    isNativeSol: false,
    isWrappedSol: false,
    symbol: shortMintLabel(mint),
    decimals: undefined,
    verifiedToken: false,
    metadataAvailable: false,
    metadataWarning: `Token metadata/decimals unavailable from Solana RPC for mint ${mint} — displaying raw atomic units.`,
  };
}

function extractVerifiedLeafFromPage(
  pageData: Uint8Array,
  expectedEpoch: number,
  expectedPageId: number,
  localSlot: number,
): { ok: true; leafCm: Uint8Array } | { ok: false; reason: string } {
  if (pageData.length !== LEAF_PAGE_SIZE || !bytesEqual(pageData.subarray(0, 8), utf8(MAGIC.LEAF))) {
    return { ok: false, reason: `On-chain LeafPage #${expectedPageId} has invalid header or length` };
  }
  const dv = new DataView(pageData.buffer, pageData.byteOffset, pageData.byteLength);
  if (dv.getUint32(8, true) !== expectedEpoch || dv.getUint32(12, true) !== expectedPageId) {
    return { ok: false, reason: `On-chain LeafPage #${expectedPageId} epoch/pageId mismatch` };
  }
  const count = dv.getUint16(16, true);
  if (count > LEAF_PAGE_CAP || localSlot >= count) {
    return {
      ok: false,
      reason: `Leaf slot #${localSlot} is not populated in LeafPage #${expectedPageId} (count=${count})`,
    };
  }
  return {
    ok: true,
    leafCm: pageData.subarray(LEAF_PAGE_HDR + localSlot * 32, LEAF_PAGE_HDR + (localSlot + 1) * 32),
  };
}

/**
 * Verify a single-transaction disclosure (`audtx1…` Scoped TX View Key, `#verify=audtx1…` URL, or `PaymentReceiptEnvelope` JSON)
 * directly against Solana consensus via direct RPC reads (`LeafPage` PDA + the token's `AssetVault` + mint metadata + optional `StealthDir`; zero Gateway, zero full-pool sync!).
 *
 * Security: ALWAYS pins `expectedProgramId` to `opts?.expectedProgramId ?? DEFAULT_PROGRAM_ID` so a spoofed custom
 * `programId` inside an untrusted `audtx1…` key can NEVER verify unless the caller explicitly opts in.
 */
export async function verifyPaymentReceiptOnChain(
  receiptOrKeyOrUrl: PaymentReceiptEnvelope | string,
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo">,
  opts?: {
    commitment?: string;
    expectedCluster?: string;
    /** Defaults to canonical `DEFAULT_PROGRAM_ID` (`AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt`). */
    expectedProgramId?: string;
    expectedMint?: string;
    expectedMinAmount?: bigint;
    /** Optional recipient `aud1…`, `audpq1…`, registered Solana address, or 64-hex `ownerPk` to assert payment destination. */
    expectedRecipientAddress?: string;
  },
): Promise<OnChainReceiptVerification> {
  const recipientChecked = Boolean(opts?.expectedRecipientAddress?.trim());
  const expectedProgramId = opts?.expectedProgramId ?? DEFAULT_PROGRAM_ID;
  const receipt =
    typeof receiptOrKeyOrUrl === "string" ? decodeTxViewKey(receiptOrKeyOrUrl) : receiptOrKeyOrUrl;
  if (!receipt) {
    return {
      ok: false,
      survivedSpend: false,
      recipientChecked,
      reason: "Invalid or corrupted audtx1… Scoped Transaction View Key",
    };
  }

  // First check all structural, programId & preimage invariants locally before touching RPC
  const preCheck = checkReceiptPreimage(receipt, {
    expectedCluster: opts?.expectedCluster,
    expectedProgramId,
    expectedMint: opts?.expectedMint,
    expectedMinAmount: opts?.expectedMinAmount,
  });
  if (!preCheck.ok) {
    return { ok: false, survivedSpend: false, recipientChecked, receipt, reason: preCheck.reason };
  }

  const commitment = opts?.commitment ?? "confirmed";
  const pageId = Math.floor(receipt.globalPos / LEAF_PAGE_CAP);
  const localSlot = receipt.globalPos % LEAF_PAGE_CAP;
  const leafPageAddr = leafPagePda(expectedProgramId, receipt.epoch, pageId).address;

  // The leaf is read and checked first: no account named by the receipt is fetched for a receipt that is not on-chain.
  const leafAcc = await rpc.getAccountInfo(leafPageAddr, commitment);

  if (!leafAcc) {
    return {
      ok: false,
      survivedSpend: false,
      recipientChecked,
      receipt,
      leafPageAddress: leafPageAddr,
      leafPageId: pageId,
      localSlot,
      reason: `On-chain LeafPage #${pageId} (${leafPageAddr}) does not exist on ${receipt.cluster}`,
    };
  }
  if (leafAcc.owner && leafAcc.owner !== expectedProgramId) {
    return {
      ok: false,
      survivedSpend: false,
      recipientChecked,
      receipt,
      leafPageAddress: leafPageAddr,
      leafPageId: pageId,
      localSlot,
      reason: `LeafPage #${pageId} owner mismatch: expected ${expectedProgramId}, got ${leafAcc.owner}`,
    };
  }

  const extracted = extractVerifiedLeafFromPage(leafAcc.data, receipt.epoch, pageId, localSlot);
  if (!extracted.ok) {
    return {
      ok: false,
      survivedSpend: false,
      recipientChecked,
      receipt,
      leafPageAddress: leafPageAddr,
      leafPageId: pageId,
      localSlot,
      reason: extracted.reason,
    };
  }

  const onchainCheck = checkReceiptAnchor(receipt, {
    onChainLeafCm: extracted.leafCm,
    expectedCluster: opts?.expectedCluster,
    expectedProgramId,
    expectedMint: opts?.expectedMint,
    expectedMinAmount: opts?.expectedMinAmount,
  });
  if (!onchainCheck.ok) {
    return {
      ok: false,
      survivedSpend: false,
      recipientChecked,
      receipt,
      leafPageAddress: leafPageAddr,
      leafPageId: pageId,
      localSlot,
      reason: onchainCheck.reason,
    };
  }

  const [assetVaults, meta, recipientRes] = await Promise.all([
    readAssetVaults(rpc, { programId: expectedProgramId, epoch: receipt.epoch, mints: [receipt.mint], commitment }),
    resolveMintDisplayMeta(receipt.mint, receipt.cluster, rpc, commitment),
    recipientChecked
      ? resolveExpectedRecipient(opts!.expectedRecipientAddress!, expectedProgramId, rpc, commitment)
      : Promise.resolve(null),
  ]);
  const mintProblem = assetMintProblem(assetVaults, receipt.epoch, receipt.mint);
  if (mintProblem) {
    return {
      ok: false,
      survivedSpend: false,
      recipientChecked,
      receipt,
      leafPageAddress: leafPageAddr,
      leafPageId: pageId,
      localSlot,
      verifiedToken: false,
      reason: mintProblem,
    };
  }

  let recipientMatches: boolean | undefined;
  let recipientCheckError: string | undefined;
  if (recipientRes) {
    if (recipientRes.ok) {
      recipientMatches = recipientRes.ownerPkHex === receipt.ownerPkHex.toLowerCase();
      if (!recipientMatches) {
        recipientCheckError = "Receipt ownerPk does not match the expected recipient address";
      }
    } else {
      recipientMatches = false;
      recipientCheckError = recipientRes.error;
    }
  }

  const invRefUtf8 = receipt.invRefHex
    ? (() => {
        try {
          return decodeInvRefUtf8(hexToBytes(receipt.invRefHex)) || undefined;
        } catch {
          return undefined;
        }
      })()
    : undefined;

  let txViewKey: string | undefined;
  try {
    txViewKey = encodeTxViewKey(receipt);
  } catch {
    // non-canonical cluster string etc.
  }

  return {
    ok: recipientMatches !== false,
    reason: recipientCheckError,
    receipt,
    txViewKey,
    leafPageAddress: leafPageAddr,
    leafPageId: pageId,
    localSlot,
    isNativeSol: meta.isNativeSol,
    isWrappedSol: meta.isWrappedSol,
    symbol: meta.symbol,
    verifiedToken: meta.verifiedToken,
    metadataAvailable: meta.metadataAvailable,
    ...(meta.metadataWarning ? { metadataWarning: meta.metadataWarning } : {}),
    decimals: meta.decimals,
    formattedAmount: formatAuditAmount(BigInt(receipt.amountAtomic), meta.decimals),
    ...(invRefUtf8 ? { invRefUtf8 } : {}),
    recipientChecked,
    ...(recipientMatches !== undefined ? { recipientMatches } : {}),
    ...(recipientCheckError ? { recipientCheckError } : {}),
    survivedSpend: onchainCheck.survivedSpend,
  };
}

export interface OnChainBundleVerification extends SelectiveDisclosureBundleVerification {
  label?: string;
  cluster?: string;
  programId?: string;
  recipientChecked?: boolean;
  recipientMatches?: boolean;
  recipientCheckError?: string;
  items: Array<{
    receipt: PaymentReceiptEnvelope;
    txViewKey?: string;
    isNativeSol: boolean;
    isWrappedSol: boolean;
    symbol: string;
    verifiedToken: boolean;
    metadataAvailable: boolean;
    metadataWarning?: string;
    decimals?: number;
    formattedAmount: string;
    invRefUtf8?: string;
  }>;
  totalsSummary: Array<{
    mint: string;
    isNativeSol: boolean;
    isWrappedSol: boolean;
    symbol: string;
    verifiedToken: boolean;
    metadataAvailable: boolean;
    metadataWarning?: string;
    decimals?: number;
    totalAtomic: bigint;
    formattedTotal: string;
  }>;
}

/**
 * Verify a Multi-TX `SelectiveDisclosureBundle` (`audren-disclosure-bundle/v1`) directly against Solana RPC
 * by fetching ONLY the unique `LeafPage` PDA(s) (batched up to 100/call) + the `AssetVault` and metadata of each token (zero Gateway, zero full-pool sync!).
 *
 * Security: ALWAYS pins `expectedProgramId` to `opts?.expectedProgramId ?? DEFAULT_PROGRAM_ID`.
 */
export async function verifySelectiveDisclosureBundleOnChain(
  bundle: SelectiveDisclosureBundle,
  rpc: Pick<GmaRpcAccountReader, "getAccountInfo"> &
    Partial<Pick<GmaRpcAccountReader, "getMultipleAccountsRich">>,
  opts?: {
    commitment?: string;
    expectedCluster?: string;
    /** Defaults to canonical `DEFAULT_PROGRAM_ID` (`AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt`). */
    expectedProgramId?: string;
    expectedMint?: string;
    /** Least amount, in atomic units, that each receipt in the bundle must carry (not the bundle's total). */
    expectedMinAmount?: bigint;
    /** Optional recipient `aud1…`, `audpq1…`, registered Solana address, or 64-hex `ownerPk` every receipt in the bundle must match. */
    expectedRecipientAddress?: string;
  },
): Promise<OnChainBundleVerification> {
  const expectedProgramId = opts?.expectedProgramId ?? DEFAULT_PROGRAM_ID;
  const recipientChecked = Boolean(opts?.expectedRecipientAddress?.trim());
  const fail = (
    reason: string,
    failedIndex?: number,
    extra?: { recipientMatches?: boolean; recipientCheckError?: string },
  ): OnChainBundleVerification => ({
    ok: false,
    verifiedCount: 0,
    totalsByMint: {},
    totalsByMintAtomic: {},
    items: [],
    totalsSummary: [],
    reason,
    ...(recipientChecked ? { recipientChecked: true } : {}),
    ...(extra?.recipientMatches !== undefined ? { recipientMatches: extra.recipientMatches } : {}),
    ...(extra?.recipientCheckError ? { recipientCheckError: extra.recipientCheckError } : {}),
    ...(failedIndex !== undefined ? { failedIndex } : {}),
  });

  // Structural + deduplication + expectedProgramId + preimage check first
  const bundleExpect: ReceiptExpectations = {
    expectedCluster: opts?.expectedCluster,
    expectedProgramId,
    expectedMint: opts?.expectedMint,
    expectedMinAmount: opts?.expectedMinAmount,
  };
  const localCheck = checkBundle(bundle, (r) => checkReceiptPreimage(r, bundleExpect));
  if (!localCheck.ok) {
    return fail(localCheck.reason ?? "Bundle validation failed", localCheck.failedIndex);
  }

  const commitment = opts?.commitment ?? "confirmed";
  const cluster = bundle.receipts[0].cluster;
  const programId = expectedProgramId;

  let expectedRecipientOwnerPkHex: string | undefined;
  if (recipientChecked && opts?.expectedRecipientAddress) {
    const resolved = await resolveExpectedRecipient(
      opts.expectedRecipientAddress,
      programId,
      rpc,
      commitment,
    );
    if (!resolved.ok) {
      return fail(resolved.error, undefined, { recipientMatches: false, recipientCheckError: resolved.error });
    }
    expectedRecipientOwnerPkHex = resolved.ownerPkHex;
    for (let i = 0; i < bundle.receipts.length; i++) {
      if (bundle.receipts[i].ownerPkHex.toLowerCase() !== expectedRecipientOwnerPkHex) {
        const msg = `Receipt #${i} recipient does not match the expected recipient address.`;
        return fail(msg, i, { recipientMatches: false, recipientCheckError: msg });
      }
    }
  }

  // Deduplicate LeafPage PDAs needed across all receipts
  const uniquePageKeys = new Map<string, { epoch: number; pageId: number; address: string }>();
  for (const r of bundle.receipts) {
    const pageId = Math.floor(r.globalPos / LEAF_PAGE_CAP);
    const k = `${r.epoch}:${pageId}`;
    if (!uniquePageKeys.has(k)) {
      uniquePageKeys.set(k, { epoch: r.epoch, pageId, address: leafPagePda(programId, r.epoch, pageId).address });
    }
  }
  const pageSpecs = Array.from(uniquePageKeys.values());
  const pageAddrs = pageSpecs.map((p) => p.address);

  const pageAccs: Array<{ data: Uint8Array; owner?: string } | null> = [];
  if (typeof rpc.getMultipleAccountsRich === "function") {
    for (let i = 0; i < pageAddrs.length; i += 100) {
      const batch = await rpc.getMultipleAccountsRich(pageAddrs.slice(i, i + 100), commitment);
      pageAccs.push(...batch.map((a) => (a ? { data: a.data, owner: a.owner } : null)));
    }
  } else {
    const fetched = await Promise.all(pageAddrs.map((addr) => rpc.getAccountInfo(addr, commitment)));
    pageAccs.push(...fetched.map((a) => (a ? { data: a.data, owner: a.owner } : null)));
  }

  const pageMap = new Map<string, { data: Uint8Array; owner?: string } | null>();
  for (let i = 0; i < pageSpecs.length; i++) {
    pageMap.set(`${pageSpecs[i].epoch}:${pageSpecs[i].pageId}`, pageAccs[i] ?? null);
  }

  // Verify every single receipt against its on-chain LeafPage commitment
  for (let i = 0; i < bundle.receipts.length; i++) {
    const r = bundle.receipts[i];
    const pageId = Math.floor(r.globalPos / LEAF_PAGE_CAP);
    const localSlot = r.globalPos % LEAF_PAGE_CAP;
    const acc = pageMap.get(`${r.epoch}:${pageId}`);
    if (!acc) {
      return fail(`On-chain LeafPage #${pageId} missing for receipt #${i}`, i);
    }
    if (acc.owner && acc.owner !== programId) {
      return fail(`LeafPage #${pageId} owner mismatch for receipt #${i}`, i);
    }
    const extracted = extractVerifiedLeafFromPage(acc.data, r.epoch, pageId, localSlot);
    if (!extracted.ok) {
      return fail(`${extracted.reason} (receipt #${i})`, i);
    }
    const check = checkReceiptAnchor(r, {
      onChainLeafCm: extracted.leafCm,
      ...bundleExpect,
    });
    if (!check.ok) {
      return fail(check.reason ?? `On-chain commitment mismatch at receipt #${i}`, i);
    }
  }

  const assetVaults: ParsedAssetVault[] = [];
  for (const epoch of new Set(bundle.receipts.map((r) => r.epoch))) {
    const mints = bundle.receipts.filter((r) => r.epoch === epoch).map((r) => r.mint);
    assetVaults.push(...(await readAssetVaults(rpc, { programId, epoch, mints, commitment })));
  }
  for (let i = 0; i < bundle.receipts.length; i++) {
    const problem = assetMintProblem(assetVaults, bundle.receipts[i].epoch, bundle.receipts[i].mint);
    if (problem) return fail(`${problem} (receipt #${i})`, i);
  }

  // Resolve display metadata for every unique mint in the bundle
  const uniqueMints = Array.from(new Set(bundle.receipts.map((r) => r.mint)));
  const metaEntries = await Promise.all(
    uniqueMints.map(async (m) => [m, await resolveMintDisplayMeta(m, cluster, rpc, commitment)] as const),
  );
  const metaByMint = new Map(metaEntries);

  const items = bundle.receipts.map((r) => {
    const meta = metaByMint.get(r.mint)!;
    let txViewKey: string | undefined;
    try {
      txViewKey = encodeTxViewKey(r);
    } catch {
      // ignore
    }
    const invRefUtf8 = r.invRefHex
      ? (() => {
          try {
            return decodeInvRefUtf8(hexToBytes(r.invRefHex)) || undefined;
          } catch {
            return undefined;
          }
        })()
      : undefined;
    return {
      receipt: r,
      txViewKey,
      isNativeSol: meta.isNativeSol,
      isWrappedSol: meta.isWrappedSol,
      symbol: meta.symbol,
      verifiedToken: meta.verifiedToken,
      metadataAvailable: meta.metadataAvailable,
      ...(meta.metadataWarning ? { metadataWarning: meta.metadataWarning } : {}),
      decimals: meta.decimals,
      formattedAmount: formatAuditAmount(BigInt(r.amountAtomic), meta.decimals),
      ...(invRefUtf8 ? { invRefUtf8 } : {}),
    };
  });

  const totalsSummary = Object.entries(localCheck.totalsByMint).map(([mint, totalAtomic]) => {
    const meta = metaByMint.get(mint)!;
    return {
      mint,
      isNativeSol: meta.isNativeSol,
      isWrappedSol: meta.isWrappedSol,
      symbol: meta.symbol,
      verifiedToken: meta.verifiedToken,
      metadataAvailable: meta.metadataAvailable,
      ...(meta.metadataWarning ? { metadataWarning: meta.metadataWarning } : {}),
      decimals: meta.decimals,
      totalAtomic,
      formattedTotal: formatAuditAmount(totalAtomic, meta.decimals),
    };
  });

  return {
    ...localCheck,
    label: bundle.label,
    cluster,
    programId,
    ...(recipientChecked ? { recipientChecked: true, recipientMatches: true } : {}),
    items,
    totalsSummary,
  };
}

/**
 * Multi-TX Selective Disclosure Bundle (`audren-disclosure-bundle/v1`, `0` Solana TXs):
 * proves a chosen subset of `PaymentReceiptEnvelope`s (e.g., vendor invoices or tax-year payments)
 * against verified on-chain `LeafPage` commitments with duplicate-receipt rejection and verified
 * per-mint totals — WITHOUT ever sharing a viewing key!
 */
export interface SelectiveDisclosureBundle {
  version: typeof SELECTIVE_DISCLOSURE_BUNDLE_VERSION;
  label: string;
  receipts: PaymentReceiptEnvelope[];
  createdAtMs: number;
}

export interface SelectiveDisclosureBundleVerification {
  ok: boolean;
  verifiedCount: number;
  totalsByMint: Record<string, bigint>;
  totalsByMintAtomic: Record<string, string>;
  reason?: string;
  failedIndex?: number;
}

export function createSelectiveDisclosureBundle(params: {
  label: string;
  receipts: readonly PaymentReceiptEnvelope[];
  nowMs?: number;
}): SelectiveDisclosureBundle {
  const label = params.label.trim();
  const labelBytes = utf8(label);
  if (labelBytes.length === 0 || labelBytes.length > 64) {
    throw new RangeError("Selective disclosure bundle label must be 1..=64 UTF-8 bytes");
  }
  if (params.receipts.length === 0 || params.receipts.length > MAX_DISCLOSURE_BUNDLE_RECEIPTS) {
    throw new RangeError(`Selective disclosure bundle must contain 1..=${MAX_DISCLOSURE_BUNDLE_RECEIPTS} receipts`);
  }
  return {
    version: SELECTIVE_DISCLOSURE_BUNDLE_VERSION,
    label,
    receipts: params.receipts.map((r) => ({ ...r })),
    createdAtMs: params.nowMs ?? Date.now(),
  };
}

/**
 * Verifies every receipt of a bundle against a ledger the caller synced and verified from Solana.
 * `trust.ledger` is required: without it no receipt has an on-chain anchor and the result is `ok: false`.
 * So is `trust.assetVaults`, the on-chain vaults of the receipts' mints (`readAssetVaults`); see `verifyPaymentReceipt`.
 * The bundle `label` and each receipt's `invRefHex` / `txSignature` are sender-supplied text, not verified.
 */
export function verifySelectiveDisclosureBundle(
  bundle: SelectiveDisclosureBundle,
  trust: {
    ledger?: AudrenLedgerState;
    assetVaults?: readonly AssetVaultMint[];
    expectedCluster?: string;
    expectedProgramId?: string;
    expectedMint?: string;
    /** Least amount, in atomic units, that each receipt must carry. */
    expectedMinAmount?: bigint;
  },
): SelectiveDisclosureBundleVerification {
  if (!trust?.ledger) {
    return {
      ok: false,
      verifiedCount: 0,
      totalsByMint: {},
      totalsByMintAtomic: {},
      reason: "No verified ledger supplied: a disclosure bundle can only be verified against on-chain LeafPages.",
    };
  }
  return checkBundle(bundle, (r) => verifyPaymentReceipt(r, trust));
}

const BUNDLE_KEYS: ReadonlySet<string> = new Set(["version", "label", "receipts", "createdAtMs"]);

/** Bundle shape, de-duplication and per-receipt checks; `checkReceipt` decides what a receipt is checked against. */
function checkBundle(
  bundle: SelectiveDisclosureBundle,
  checkReceipt: (r: PaymentReceiptEnvelope) => { ok: boolean; reason?: string },
): SelectiveDisclosureBundleVerification {
  const fail = (reason: string, failedIndex?: number): SelectiveDisclosureBundleVerification => ({
    ok: false,
    verifiedCount: 0,
    totalsByMint: {},
    totalsByMintAtomic: {},
    reason,
    ...(failedIndex !== undefined ? { failedIndex } : {}),
  });
  if (!bundle || typeof bundle !== "object" || bundle.version !== SELECTIVE_DISCLOSURE_BUNDLE_VERSION) {
    return fail("Unsupported selective disclosure bundle version");
  }
  for (const key of Object.keys(bundle)) {
    if (!BUNDLE_KEYS.has(key)) return fail(`Bundle carries an unknown field "${key.slice(0, 32)}"`);
  }
  const labelBytes = utf8(typeof bundle.label === "string" ? bundle.label.trim() : "");
  if (labelBytes.length === 0 || labelBytes.length > 64) {
    return fail("Bundle label must be 1..=64 UTF-8 bytes");
  }
  if (
    !Array.isArray(bundle.receipts) ||
    bundle.receipts.length === 0 ||
    bundle.receipts.length > MAX_DISCLOSURE_BUNDLE_RECEIPTS
  ) {
    return fail(`Bundle must contain 1..=${MAX_DISCLOSURE_BUNDLE_RECEIPTS} receipts`);
  }
  const seen = new Set<string>();
  const seenCommitments = new Set<string>();
  const totalsByMint: Record<string, bigint> = {};
  const bundleCluster = bundle.receipts[0]?.cluster;
  const bundleProgramId = bundle.receipts[0]?.programId;
  for (let i = 0; i < bundle.receipts.length; i++) {
    const r = bundle.receipts[i];
    if (!r || !Number.isInteger(r.epoch) || r.epoch < 0 || !Number.isInteger(r.globalPos) || r.globalPos < 0) {
      return fail(`Invalid epoch or globalPos at index ${i}`, i);
    }
    if (r.cluster !== bundleCluster || r.programId !== bundleProgramId) {
      return fail(`Receipts in a disclosure bundle must share the same cluster and programId (mismatch at index ${i})`, i);
    }
    const dedupKey = `${r.epoch}|${r.globalPos}`;
    if (seen.has(dedupKey)) {
      return fail(`Duplicate (epoch, globalPos) receipt at index ${i}`, i);
    }
    seen.add(dedupKey);
    const res = checkReceipt(r);
    if (!res.ok) {
      return fail(res.reason ?? `Receipt verification failed at index ${i}`, i);
    }
    const cmNorm = r.commitmentHex.toLowerCase();
    if (seenCommitments.has(cmNorm)) {
      return fail(`Duplicate note commitment at index ${i}`, i);
    }
    seenCommitments.add(cmNorm);
    totalsByMint[r.mint] = (totalsByMint[r.mint] ?? 0n) + BigInt(r.amountAtomic);
  }
  const totalsByMintAtomic: Record<string, string> = {};
  for (const [mint, total] of Object.entries(totalsByMint)) {
    totalsByMintAtomic[mint] = total.toString();
  }
  return {
    ok: true,
    verifiedCount: bundle.receipts.length,
    totalsByMint,
    totalsByMintAtomic,
  };
}

// =============================================================================
// Mode 3: Post-Quantum ZK Threshold Balance Proof (`0` Solana TXs!)
// =============================================================================

export interface ImtShardSnapshot {
  shardId: number;
  nextIdx: number;
  root: Uint8Array; // 32 B
}

/**
 * The pool and the nullifier shards of a proof's notes as of ONE moment, `slot`. All of it must come from one read
 * (`fetchFinalizedPoolSnapshot`) or one synced ledger: with a shard from before a spend and a pool from after it, a spent
 * note and its change both look like current holdings.
 */
export interface PermissionSnapshot {
  slot: bigint;
  epoch: number;
  forestSeq: number;
  forestHash: Uint8Array; // 32 B
  imtShards: ImtShardSnapshot[];
}

export function computeImtRootsDigest(shards: readonly ImtShardSnapshot[]): Uint8Array {
  const sorted = shards.slice().sort((a, b) => a.shardId - b.shardId);
  const buf = new Uint8Array(sorted.length * 37);
  const dv = new DataView(buf.buffer);
  for (let i = 0; i < sorted.length; i++) {
    const off = i * 37;
    buf[off] = sorted[i].shardId & 0xff;
    dv.setUint32(off + 1, sorted[i].nextIdx >>> 0, true);
    buf.set(sorted[i].root, off + 5);
  }
  return sha256Slices(utf8("AUDR-IMT-SNAP|"), buf);
}

export function permissionSnapshotsEqual(a: PermissionSnapshot, b: PermissionSnapshot): boolean {
  if (
    a.slot !== b.slot ||
    a.epoch !== b.epoch ||
    a.forestSeq !== b.forestSeq ||
    !bytesEqual(a.forestHash, b.forestHash) ||
    a.imtShards.length !== b.imtShards.length
  ) {
    return false;
  }
  const sa = a.imtShards.slice().sort((x, y) => x.shardId - y.shardId);
  const sb = b.imtShards.slice().sort((x, y) => x.shardId - y.shardId);
  for (let i = 0; i < sa.length; i++) {
    if (sa[i].shardId !== sb[i].shardId || sa[i].nextIdx !== sb[i].nextIdx || !bytesEqual(sa[i].root, sb[i].root)) {
      return false;
    }
  }
  return true;
}

export interface ImtNonMembershipProof {
  shardId: number;
  nextIdx: number;
  witnessBytes: Uint8Array;
}

export interface ThresholdBalanceProof {
  suiteId: ProofSuiteId;
  programId: string;
  epoch: number;
  expiresAtSlot: bigint;
  verifierId: Uint8Array; // 32 B
  scopeId: number;
  proofBytes: Uint8Array;
  nf1: Uint8Array; // 32 B
  nf2?: Uint8Array; // 32 B
  cmSurplus: Uint8Array; // 32 B
  imtProof1: ImtNonMembershipProof;
  imtProof2?: ImtNonMembershipProof;
  threshold: bigint;
  assetId: AssetIdKb;
  challenge: Uint8Array; // 32 B
  proveMs?: number;
}

/** Generate a Mode 3 PQ ZK Threshold Balance Proof (`SUITE_1IN_UNION` for 1 note, `SUITE_2IN_UNION` for 2 notes — 100% zero-conjecture!). */
export function generateMode3ThresholdProof(params: {
  prover: AudrenWasmProver;
  programId?: string;
  epoch: number;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  imt: ImtClient;
  in1: AudrenInputWitness;
  in2?: AudrenInputWitness;
  threshold: bigint;
  expiresAtSlot: bigint;
  verifierId: Uint8Array;
  scopeId: number;
  challenge: Uint8Array;
  seed?: Uint8Array;
}): ThresholdBalanceProof {
  if (params.threshold <= 0n) throw new RangeError("Mode 3 threshold must be > 0");
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const hasIn2 = Boolean(params.in2);
  const suiteId: ProofSuiteId = hasIn2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
  const proved = params.prover.proveMode3({
    suiteId,
    programId: pid,
    epoch: params.epoch,
    forestRoots: params.forestRoots,
    forestBasePos: params.forestBasePos,
    in1: params.in1,
    in2: params.in2,
    minThreshold: params.threshold,
    expiresAtSlot: params.expiresAtSlot,
    verifierId: params.verifierId,
    scopeId: params.scopeId,
    verifierChallenge: params.challenge,
    seed: params.seed,
  });

  const s1 = proved.nf1[0];
  const imtProof1: ImtNonMembershipProof = {
    shardId: s1,
    nextIdx: params.imt.shards[s1].nextIdx(),
    witnessBytes: params.imt.buildWitness(proved.nf1),
  };

  let nf2: Uint8Array | undefined;
  let imtProof2: ImtNonMembershipProof | undefined;
  if (hasIn2) {
    if (bytesEqual(proved.nf2, proved.nf1)) throw new Error("Duplicate nullifiers in 2-in Mode 3 proof");
    nf2 = proved.nf2;
    const s2 = nf2[0];
    imtProof2 = {
      shardId: s2,
      nextIdx: params.imt.shards[s2].nextIdx(),
      witnessBytes: params.imt.buildWitness(nf2),
    };
  }

  return {
    suiteId,
    programId: pid,
    epoch: params.epoch,
    expiresAtSlot: params.expiresAtSlot,
    verifierId: params.verifierId.slice(),
    scopeId: params.scopeId,
    proofBytes: proved.proofBytes,
    nf1: proved.nf1,
    nf2,
    cmSurplus: proved.remCm,
    imtProof1,
    imtProof2,
    threshold: params.threshold,
    assetId: [params.in1.assetId[0], params.in1.assetId[1]],
    challenge: params.challenge.slice(),
    proveMs: proved.proveMs,
  };
}

/**
 * What the VERIFIER requires of a Mode 3 proof. A proof names its own threshold, asset, verifier,
 * challenge and program, so checking it only against itself accepts a proof made for someone else,
 * for a dust amount, or against another program. Every field here is compared with the proof before
 * any cryptography runs.
 */
export interface Mode3Expectations {
  /** Program the holdings must be in (the caller's, never the proof's). */
  programId: string;
  /** Mint the holdings must be denominated in (`SYSTEM_PROGRAM_ID` for native SOL). */
  mint: string;
  /** Smallest threshold the verifier accepts; the proof's threshold must be at least this. */
  minThreshold: bigint;
  /** 32-byte verifier identity the proof must be addressed to. */
  verifierId: Uint8Array;
  /** 32-byte challenge the verifier issued for this proof. */
  challenge: Uint8Array;
  /** Scope the proof must carry, when the verifier uses scopes. */
  scopeId?: number;
}

/**
 * Copies a presented proof, reading each field once, and returns `null` unless every field has the type it claims. The
 * proof system sees the bytes while the spent checks see the JavaScript values, so a value that is not a real
 * `Uint8Array` of the right length could mean one note to the first and another, or none, to the second.
 */
function readThresholdProof(presented: ThresholdBalanceProof): ThresholdBalanceProof | null {
  if (!presented || typeof presented !== "object") return null;
  const { suiteId, programId, epoch, expiresAtSlot, scopeId, threshold, proofBytes, assetId } = presented;
  const nf2 = presented.nf2 ?? undefined;
  const imtProof2 = presented.imtProof2 ?? undefined;
  if (suiteId !== SUITE_1IN_UNION && suiteId !== SUITE_2IN_UNION) return null;
  const hasSecondNote = suiteId === SUITE_2IN_UNION;
  if ((nf2 !== undefined) !== hasSecondNote || (imtProof2 !== undefined) !== hasSecondNote) return null;
  if (typeof programId !== "string" || !isU32(epoch) || !isU32(scopeId)) return null;
  if (typeof expiresAtSlot !== "bigint" || typeof threshold !== "bigint") return null;
  if (!Array.isArray(assetId) || !isU32(assetId[0]) || !isU32(assetId[1])) return null;

  const bytes = (value: unknown, length: number): Uint8Array | null =>
    isByteArray(value, length) ? new Uint8Array(value) : null;
  const anyLength = (value: Uint8Array | undefined): Uint8Array | null => bytes(value, value?.length ?? 0);
  const imtProof = (p: ImtNonMembershipProof | undefined): ImtNonMembershipProof | null => {
    if (!p || typeof p !== "object") return null;
    const { shardId, nextIdx } = p;
    const witnessBytes = anyLength(p.witnessBytes);
    return isU32(shardId) && isU32(nextIdx) && witnessBytes ? { shardId, nextIdx, witnessBytes } : null;
  };
  const proof = {
    proofBytes: anyLength(proofBytes),
    nf1: bytes(presented.nf1, 32),
    cmSurplus: bytes(presented.cmSurplus, 32),
    verifierId: bytes(presented.verifierId, 32),
    challenge: bytes(presented.challenge, 32),
    imtProof1: imtProof(presented.imtProof1),
    ...(hasSecondNote ? { nf2: bytes(nf2, 32), imtProof2: imtProof(imtProof2) } : {}),
  };
  if (Object.values(proof).some((v) => v === null)) return null;
  return {
    ...(proof as Pick<ThresholdBalanceProof, "proofBytes" | "nf1" | "cmSurplus" | "verifierId" | "challenge" | "imtProof1" | "nf2" | "imtProof2">),
    suiteId,
    programId,
    epoch,
    expiresAtSlot,
    scopeId,
    threshold,
    assetId: [assetId[0], assetId[1]],
  };
}

/**
 * Verify a Mode 3 PQ ZK Threshold Balance Proof offline against `MaspPool` forest + `PermissionSnapshot`
 * IMT shard root(s), `expected` terms the verifier chose, and `currentSlot` from the Solana clock the
 * verifier read itself (a proof whose `expiresAtSlot` has passed is rejected).
 *
 * `assetVaults` must hold the on-chain `AssetVault` of `expected.mint` (`readAssetVaults`, or the `mints` option of
 * `fetchFinalizedPoolSnapshot`). The proof names its token only by a 62-bit id; the vault shows which mint that is.
 *
 * `ok` means that the notes were unspent at `snapshotSlot`. How old a snapshot you accept is yours to decide here;
 * `PermissionProofVerifier.verifyPresentation` has a limit. `scopeId` is the scope the proof was made for, compared only
 * when `expected.scopeId` is given.
 */
export function verifyMode3ThresholdProof(params: {
  prover: AudrenWasmProver;
  proof: ThresholdBalanceProof;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  snapshot: PermissionSnapshot;
  currentSlot: bigint;
  assetVaults: readonly AssetVaultMint[];
  expected: Mode3Expectations;
}): { ok: boolean; reason?: string; scopeId?: number; snapshotSlot?: bigint } {
  const { forestRoots, forestBasePos, snapshot, currentSlot, expected } = params;
  const tbp = readThresholdProof(params.proof);
  if (!tbp) return { ok: false, reason: "Malformed proof: a field is missing or has the wrong type or length" };
  if (tbp.threshold <= 0n || tbp.epoch !== snapshot.epoch) {
    return { ok: false, reason: "Invalid threshold or epoch mismatch" };
  }
  if (!expected) return { ok: false, reason: "Verifier expectations are required" };
  if (tbp.programId !== expected.programId) return { ok: false, reason: "Proof is for a different program" };
  let expectedAsset: AssetIdKb;
  try {
    expectedAsset = deriveAssetId(expected.mint);
  } catch {
    return { ok: false, reason: "Expected mint is not a valid address" };
  }
  if (tbp.assetId[0] !== expectedAsset[0] || tbp.assetId[1] !== expectedAsset[1]) {
    return { ok: false, reason: "Proof is for a different asset" };
  }
  const mintProblem = assetMintProblem(params.assetVaults, tbp.epoch, expected.mint);
  if (mintProblem) return { ok: false, reason: mintProblem };
  if (typeof expected.minThreshold !== "bigint") {
    return { ok: false, reason: "Thresholds must be bigint values" };
  }
  if (expected.minThreshold <= 0n || tbp.threshold < expected.minThreshold) {
    return { ok: false, reason: "Proof threshold is below the required minimum" };
  }
  if (expected.verifierId.length !== 32 || !bytesEqual(tbp.verifierId, expected.verifierId)) {
    return { ok: false, reason: "Proof is addressed to a different verifier" };
  }
  if (expected.challenge.length !== 32 || !bytesEqual(tbp.challenge, expected.challenge)) {
    return { ok: false, reason: "Proof does not answer this verifier's challenge" };
  }
  if (expected.scopeId !== undefined && tbp.scopeId !== expected.scopeId) {
    return { ok: false, reason: "Proof scope mismatch" };
  }
  if (currentSlot > tbp.expiresAtSlot) return { ok: false, reason: "Proof has expired" };
  const fHash = computeForestSnapshotHash(forestRoots, forestBasePos);
  if (!bytesEqual(fHash, snapshot.forestHash)) {
    return { ok: false, reason: "MaspPool forest snapshot hash mismatch" };
  }
  if (tbp.nf2 && bytesEqual(tbp.nf1, tbp.nf2)) {
    return { ok: false, reason: "Duplicate nullifiers" };
  }
  const cryptoOk = params.prover.verifyMode3({
    suiteId: tbp.suiteId,
    programId: tbp.programId,
    epoch: tbp.epoch,
    forestRoots,
    forestBasePos,
    nf1: tbp.nf1,
    nf2: tbp.nf2,
    remCm: tbp.cmSurplus,
    minThreshold: tbp.threshold,
    assetId: tbp.assetId,
    expiresAtSlot: tbp.expiresAtSlot,
    currentSlot,
    verifierId: tbp.verifierId,
    scopeId: tbp.scopeId,
    verifierChallenge: tbp.challenge,
    proofBytes: tbp.proofBytes,
  });
  if (!cryptoOk) {
    return { ok: false, reason: "SmallWood+GKR Mode 3 verification failed" };
  }

  const s1 = tbp.nf1[0];
  const snap1 = snapshot.imtShards.find((s) => s.shardId === s1);
  if (
    !snap1 ||
    tbp.imtProof1.shardId !== s1 ||
    snap1.nextIdx !== tbp.imtProof1.nextIdx ||
    !verifyImtNonMembershipBytes(snap1.root, snap1.nextIdx, tbp.nf1, tbp.imtProof1.witnessBytes)
  ) {
    return { ok: false, reason: "Input note #1 nullifier is spent or IMT shard witness invalid" };
  }

  if (tbp.nf2 !== undefined) {
    const p2 = tbp.imtProof2;
    const s2 = tbp.nf2[0];
    const snap2 = snapshot.imtShards.find((s) => s.shardId === s2);
    if (
      !p2 ||
      !snap2 ||
      p2.shardId !== s2 ||
      snap2.nextIdx !== p2.nextIdx ||
      !verifyImtNonMembershipBytes(snap2.root, snap2.nextIdx, tbp.nf2, p2.witnessBytes)
    ) {
      return { ok: false, reason: "Input note #2 nullifier is spent or IMT shard witness invalid" };
    }
  }
  return { ok: true, scopeId: tbp.scopeId, snapshotSlot: snapshot.slot };
}

// =============================================================================
// Authoritative Solana Consensus Clock & Finalized Pool/IMT Snapshot Reader
// =============================================================================

export interface SolanaClockState {
  slot: bigint;
  epochStartTimestamp: bigint;
  epoch: bigint;
  leaderScheduleEpoch: bigint;
  unixTimestamp: number;
}

export function parseSolanaClockAccount(data: Uint8Array): SolanaClockState {
  if (data.byteLength < 40) throw new RangeError(`Clock sysvar must be >= 40 B, got ${data.byteLength}`);
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const unixTimestamp = Number(dv.getBigInt64(32, true));
  if (!Number.isSafeInteger(unixTimestamp) || unixTimestamp <= 0) {
    throw new RangeError(`Invalid Solana Clock unix_timestamp: ${unixTimestamp}`);
  }
  return {
    slot: dv.getBigUint64(0, true),
    epochStartTimestamp: dv.getBigInt64(8, true),
    epoch: dv.getBigUint64(16, true),
    leaderScheduleEpoch: dv.getBigUint64(24, true),
    unixTimestamp,
  };
}

export interface FinalizedMaspSnapshot {
  cluster: string;
  programId: string;
  poolPda: string;
  epoch: number;
  forestSeq: number;
  forestRoots: DigestKb[];
  forestBasePos: Uint32Array;
  forestHash: Uint8Array;
  imtShards: ImtShardSnapshot[];
  /** The on-chain vaults behind the asset ids of the `mints` asked for. */
  assetVaults: ParsedAssetVault[];
  slot?: bigint;
  unixTimestamp?: number;
}

/** An RPC client that reads several accounts as of one moment (`SolanaRpcClient` does). */
export type SnapshotRpcReader = Required<Pick<GmaRpcAccountReader, "getMultipleAccountsRich">>;

/** Most accounts Solana returns from one `getMultipleAccounts` call. */
const MAX_ACCOUNTS_PER_READ = 100;
const MAX_SNAPSHOT_ATTEMPTS = 5;

/**
 * Reads the pool, the clock, the nullifier shards `shardIds` and the vaults of `mints` as they were at ONE moment.
 *
 * Solana answers one `getMultipleAccounts` call from one state, and up to 98 shards and vaults fit in one. When more are
 * asked for, every call also reads the pool: each spend changes the pool's spend counter, so calls that return the same
 * pool also saw the same shards, whichever RPC node answered. Otherwise all of it is read again.
 */
export async function fetchFinalizedPoolSnapshot(
  rpc: SnapshotRpcReader,
  opts?: {
    cluster?: string;
    programId?: string;
    epoch?: number;
    shardIds?: readonly number[];
    /** Tokens whose `AssetVault` to read, for `verifyMode3ThresholdProof` and `verifyPresentation`. */
    mints?: readonly string[];
    commitment?: string;
    requireOnChainClock?: boolean;
  },
): Promise<FinalizedMaspSnapshot> {
  const pid = opts?.programId ?? DEFAULT_PROGRAM_ID;
  const epoch = opts?.epoch ?? 0;
  const commitment = opts?.commitment ?? "finalized";
  const pda = maspPoolPda(pid, epoch).address;
  const shardIds = Array.from(new Set(opts?.shardIds ?? []));
  if (typeof rpc.getMultipleAccountsRich !== "function") {
    throw new Error(
      "This RPC client has no getMultipleAccountsRich, so it cannot read the pool and its spend records as of one moment, " +
        "and a proof checked against them could count spent funds. Use SolanaRpcClient, or add that method.",
    );
  }

  const fixed = [pda, SYSVAR_CLOCK_ID];
  const rest = [
    ...shardIds.map((s) => imtShardPda(pid, epoch, s).address),
    ...assetVaultAddresses(pid, epoch, opts?.mints ?? []),
  ];
  const perRead = MAX_ACCOUNTS_PER_READ - fixed.length;
  const batches: string[][] = [];
  for (let i = 0; i === 0 || i < rest.length; i += perRead) batches.push([...fixed, ...rest.slice(i, i + perRead)]);

  const readAll = async () => {
    const reads = await Promise.all(batches.map((keys) => rpc.getMultipleAccountsRich(keys, commitment)));
    reads.forEach((accounts, i) => {
      if (accounts.length !== batches[i].length) throw new Error("Solana RPC returned another number of accounts than requested");
    });
    return reads;
  };
  const samePool = (reads: Awaited<ReturnType<typeof readAll>>): boolean =>
    reads.every(([p]) => p === reads[0][0] || (p && reads[0][0] && bytesEqual(p.data, reads[0][0].data)));
  let reads = await readAll();
  for (let attempt = 1; !samePool(reads); attempt++) {
    if (attempt >= MAX_SNAPSHOT_ATTEMPTS) {
      throw new Error(
        "The pool changed during every attempt to read it, so its state at one moment is not known. The funds in it are not " +
          "affected. Try again, or ask for fewer shards.",
      );
    }
    reads = await readAll();
  }
  const [pAcc, cAcc] = reads[0];
  const others = reads.flatMap((accounts) => accounts.slice(fixed.length));
  const shardAccs = others.slice(0, shardIds.length);
  const assetVaults = parseAssetVaultAccounts(others.slice(shardIds.length), pid);

  if (!pAcc || pAcc.data.length !== MASP_POOL_SIZE || !bytesEqual(pAcc.data.subarray(0, 8), utf8(MAGIC.POOL))) {
    throw new Error(`MaspPool (${pda}) missing or invalid on RPC`);
  }
  if (pAcc.owner !== pid) throw new Error(`MaspPool owner mismatch: expected ${pid}, got ${pAcc.owner}`);
  const pool = parseMaspPool(pAcc.data);
  if (pool.epoch !== epoch) throw new Error(`MaspPool (${pda}) reports another epoch than ${epoch}`);
  const forestBasePos = buildFullBasePos(pool.activeBasePos, pool.sealedCount);
  const forestHash = computeForestSnapshotHash(pool.roots, forestBasePos);

  const imtShards: ImtShardSnapshot[] = [];
  for (let i = 0; i < shardIds.length; i++) {
    const sAcc = shardAccs[i];
    if (sAcc && sAcc.owner === pid) {
      const parsed = parseImtShard(sAcc.data);
      if (parsed.epoch !== epoch || parsed.shard !== shardIds[i]) throw new Error(`ImtShard #${shardIds[i]} epoch/id mismatch`);
      imtShards.push({ shardId: parsed.shard, nextIdx: parsed.nextIdx, root: parsed.root });
    }
  }

  let slot: bigint | undefined;
  let unixTimestamp: number | undefined;
  if (cAcc && cAcc.data.length === 40 && (!cAcc.owner || cAcc.owner === SYSVAR_OWNER_ID)) {
    const clk = parseSolanaClockAccount(cAcc.data);
    slot = clk.slot;
    unixTimestamp = clk.unixTimestamp;
  } else if (opts?.requireOnChainClock) {
    throw new Error("Solana SysvarC1ock missing or invalid on RPC");
  }

  return {
    cluster: opts?.cluster ?? "mainnet-beta",
    programId: pid,
    poolPda: pda,
    epoch,
    forestSeq: pool.nextSeq,
    forestRoots: pool.roots,
    forestBasePos,
    forestHash,
    imtShards,
    assetVaults,
    ...(slot !== undefined ? { slot } : {}),
    ...(unixTimestamp !== undefined ? { unixTimestamp } : {}),
  };
}
