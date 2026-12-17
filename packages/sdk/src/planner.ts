/**
 * Intelligent Payment Planner, Automatic Note Selection, Contact-Channel Reuse,
 * One-Way Escrow Payouts / Private Card Funding (zero program changes), and
 * Actionable On-Chain Error Translation.
 *
 * Works identically for BOTH direct self-pay Solana clients AND Gateway-relayed clients.
 */

import {
  AUDREN_ERROR,
  DEFAULT_PROGRAM_ID,
  ESCROW_FLAGS,
  ESCROW_FLAGS2,
  PAUSE_STATE,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  WSOL_MINT,
} from "./constants.js";
import {
  buildExecViaEscrowHeader183,
  computeEscrowCtxHash,
  createCloseProofBufIx,
  createCloseTicketIx,
  createExecViaEscrowIx,
  createInitOrResetBufIx,
  createVerifyAndMintTicketIx,
  createWriteChunkIx,
} from "./instructions.js";
import {
  CHANNEL_LOOKAHEAD,
  channelViewTag,
  decodeDepositMemo,
  decodeTxMemoBody,
  encodeTxMemo,
} from "./memos.js";
import {
  associatedTokenAddress,
  bytesEqual,
  bytesToHex,
  concatBytes,
  deriveAssetIdKb,
  escrowPda,
  hexToBytes,
  vaultAuthPda,
} from "./pda.js";
import { computeNullifierKb, digestFromBytes, digestToBytes, zeroDigestAt, type DigestKb } from "./poseidon2.js";
import type { WasmInputWitness, WasmJoinSplitRequest, WasmJoinSplitResult } from "./prover-entry.js";
import {
  SOLANA_TX_V1_MAX_SIZE,
  TYPED_SIGNER_SCHEME,
  buildCreateAccountWithSeedIx,
  buildCreateAtaIdempotentIx,
  computeProofUploadPlan,
  deriveAddressWithSeed,
  isTypedSigner,
  type AccountMeta,
  type AnySolanaSigner,
  type Ed25519Signer,
  type SolanaInstruction,
  type SolanaRpcClient,
} from "./solana-tx.js";
import { computeToken2022TransferFee } from "./tokens.js";
import type { GatewayEnsureAtaSpec } from "./gateway-client.js";
import type { AudrenWallet, CommitmentTree, IndexedNullifierTree, KemEntry, LedgerRecord, RecoveredNote } from "./trees.js";
import { deriveDeterministicContactChannel } from "./xwing.js";

// =============================================================================
// 1. Automatic 1-or-2 Note Selection (never silently triggers extra consolidation proofs!)
// =============================================================================

export interface NoteSelectionSuccess {
  ok: true;
  selected: [RecoveredNote] | [RecoveredNote, RecoveredNote];
  totalSelected: bigint;
  change: bigint;
  exactMatch: boolean;
}

export interface NoteSelectionFailure {
  ok: false;
  needsConsolidation: boolean;
  totalBalance: bigint;
  maxTwoNoteAmount: bigint;
  shortfall: bigint;
  /** When `needsConsolidation` is true, the two largest notes the user may approve merging first. */
  recommendedMergePair?: [RecoveredNote, RecoveredNote];
}

export type NoteSelectionResult = NoteSelectionSuccess | NoteSelectionFailure;

export function selectSpendableNotes(
  notes: readonly RecoveredNote[],
  assetId: DigestKb,
  targetAtomic: bigint,
): NoteSelectionResult {
  if (targetAtomic <= 0n) {
    throw new RangeError("targetAtomic must be strictly positive");
  }
  const assetBytes = digestToBytes(assetId);
  const eligible = notes
    .filter((n) => n.amount > 0n && bytesEqual(digestToBytes(n.assetId), assetBytes))
    .slice()
    .sort((a, b) => (a.amount < b.amount ? -1 : a.amount > b.amount ? 1 : a.leafIdx - b.leafIdx));

  let totalBalance = 0n;
  for (const n of eligible) totalBalance += n.amount;

  // 1. Exact single-note match (zero change — ideal for full Exit or exact transfer).
  for (const n of eligible) {
    if (n.amount === targetAtomic) {
      return { ok: true, selected: [n], totalSelected: n.amount, change: 0n, exactMatch: true };
    }
  }

  // 2. Exact two-note match (zero change — preserves cheaper 0x0B Full Exit & Soft Pause exits even when a larger single note exists!).
  for (let i = 0; i < eligible.length; i++) {
    for (let j = i + 1; j < eligible.length; j++) {
      const sum = eligible[i].amount + eligible[j].amount;
      if (sum === targetAtomic) {
        return {
          ok: true,
          selected: [eligible[j], eligible[i]],
          totalSelected: sum,
          change: 0n,
          exactMatch: true,
        };
      }
    }
  }

  // 3. Smallest single note > targetAtomic (1 input, minimal note splitting).
  for (const n of eligible) {
    if (n.amount > targetAtomic) {
      return {
        ok: true,
        selected: [n],
        totalSelected: n.amount,
        change: n.amount - targetAtomic,
        exactMatch: false,
      };
    }
  }

  // 4. Optimal 2-note pair with smallest surplus > targetAtomic.
  let bestPair: [RecoveredNote, RecoveredNote] | null = null;
  let bestSum = 0n;
  for (let i = 0; i < eligible.length; i++) {
    for (let j = i + 1; j < eligible.length; j++) {
      const sum = eligible[i].amount + eligible[j].amount;
      if (sum > targetAtomic && (bestPair === null || sum < bestSum)) {
        bestPair = [eligible[j], eligible[i]];
        bestSum = sum;
      }
    }
  }
  if (bestPair) {
    return {
      ok: true,
      selected: bestPair,
      totalSelected: bestSum,
      change: bestSum - targetAtomic,
      exactMatch: false,
    };
  }

  const maxTwoNoteAmount =
    eligible.length >= 2
      ? eligible[eligible.length - 1].amount + eligible[eligible.length - 2].amount
      : eligible.length === 1
        ? eligible[0].amount
        : 0n;
  const needsConsolidation = totalBalance >= targetAtomic && eligible.length >= 3;
  return {
    ok: false,
    needsConsolidation,
    totalBalance,
    maxTwoNoteAmount,
    shortfall: totalBalance >= targetAtomic ? 0n : targetAtomic - totalBalance,
    recommendedMergePair:
      needsConsolidation && eligible.length >= 2
        ? [eligible[eligible.length - 1], eligible[eligible.length - 2]]
        : undefined,
  };
}

// =============================================================================
// 2. Persistent Contact-Channel Book (~86% fee savings on repeat private transfers!)
// =============================================================================

export interface SavedContactChannel {
  spendPkHex: string;
  channelSsHex: string;
  nextCounter: number;
  epoch?: number;
  seedRecoverable?: boolean;
  address?: string;
  label?: string;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface RecoveredOutgoingPayment {
  epoch: number;
  counter: number;
  bidx: bigint;
  slot: number;
  kind: "deposit" | "transact";
  amount?: bigint;
  assetId?: DigestKb;
}

export interface RecoveredOutgoingContactChannel {
  established: boolean;
  /** Active epoch (`undefined` if never established on-chain). */
  activeEpoch?: number;
  /** All epochs (`0..=activeEpoch`) discovered on `KemPage`. */
  establishedEpochs: number[];
  /** Active channel secret (matches `activeEpoch` when established, or `epoch = 0` for first contact). */
  channelSecret: Uint8Array;
  /** Active X-Wing ciphertext (`1,120 B`) for `activeEpoch` (or `epoch = 0` if not yet established). */
  ciphertext: Uint8Array;
  /** Next unused `chanK` counter for `activeEpoch` (`0` if never established). */
  nextCounter: number;
  /** Next fresh epoch to use if explicitly rotating the contact channel key (`0` if not established, else `activeEpoch + 1`). */
  nextRotationEpoch: number;
  /** Outgoing payments recovered on the active epoch (`amount`/`assetId` populated when `knownAssets` is passed). */
  payments: RecoveredOutgoingPayment[];
}

export interface PreparedOutgoingContactChannel {
  /** `true` if a `1,120 B` X-Wing capsule must be attached to `KemPage`; `false` for `0 B` repeat contact reuse. */
  needsKem: boolean;
  epoch: number;
  channelSecret: Uint8Array;
  /** Present only when `needsKem === true` (never duplicates an existing on-chain ciphertext). */
  kemCiphertext?: Uint8Array;
  counter: number;
  rotated: boolean;
}

/**
 * Recover an outgoing Contact Channel directly from the sender's 32-byte master seed and
 * already-synced `gMA` `KemPage` + `CompactLedgerPage` records — zero encrypted backup,
 * zero public sender/recipient graph, and zero off-chain indexer required.
 *
 * Probes epochs `0, 1, 2, ...` deterministically against `kemEntries` until the first unseen
 * epoch, then scans `ledgerRecords` to recover the exact `nextCounter` (and outgoing payment
 * amounts when `knownAssets` is provided).
 */
export function recoverOutgoingContactChannel(params: {
  senderSeed: Uint8Array;
  recipientSpendPk: Uint8Array;
  recipientXwingPk: Uint8Array;
  kemEntries: readonly KemEntry[];
  ledgerRecords: readonly LedgerRecord[];
  knownAssets?: DigestKb[];
  maxEpochs?: number;
  lookahead?: number;
}): RecoveredOutgoingContactChannel {
  const maxEpochs = params.maxEpochs ?? 64;
  const lookahead = params.lookahead ?? CHANNEL_LOOKAHEAD;
  const recipientPkKb = digestFromBytes(params.recipientSpendPk);
  if (!recipientPkKb) {
    throw new RangeError("recipientSpendPk must be a canonical 32-byte KoalaBear digest");
  }

  // Index existing KemPage ciphertexts for O(1) presence lookup across epochs.
  const kemCtSet = new Set<string>();
  for (const ke of params.kemEntries) {
    kemCtSet.add(bytesToHex(ke.ct));
  }

  const establishedEpochs: number[] = [];
  let active = deriveDeterministicContactChannel(
    params.senderSeed,
    params.recipientSpendPk,
    params.recipientXwingPk,
    0,
  );

  for (let epoch = 0; epoch < maxEpochs; epoch++) {
    const cand =
      epoch === 0
        ? active
        : deriveDeterministicContactChannel(
            params.senderSeed,
            params.recipientSpendPk,
            params.recipientXwingPk,
            epoch,
          );
    if (!kemCtSet.has(bytesToHex(cand.ciphertext))) {
      break;
    }
    establishedEpochs.push(epoch);
    active = cand;
  }

  if (establishedEpochs.length === 0) {
    return {
      established: false,
      activeEpoch: undefined,
      establishedEpochs: [],
      channelSecret: active.channelSecret,
      ciphertext: active.ciphertext,
      nextCounter: 0,
      nextRotationEpoch: 0,
      payments: [],
    };
  }

  const activeEpoch = establishedEpochs[establishedEpochs.length - 1];
  const chSs = active.channelSecret;
  const knownAssets = params.knownAssets;
  const payments: RecoveredOutgoingPayment[] = [];

  // Sliding lookahead counter scanner mirroring recipient `ContactChannelTable` semantics.
  const tagMap = new Map<number, number[]>();
  const consumed = new Set<number>();
  let baseK = 0;
  let nextIndexK = 0;
  let maxMatchedK = -1;

  const vtKey = (vt: Uint8Array): number => vt[0] | (vt[1] << 8) | (vt[2] << 16);
  const insertK = (k: number): void => {
    const key = vtKey(channelViewTag(chSs, k));
    const list = tagMap.get(key);
    if (list) list.push(k);
    else tagMap.set(key, [k]);
  };
  const removeK = (k: number): void => {
    const key = vtKey(channelViewTag(chSs, k));
    const list = tagMap.get(key);
    if (!list) return;
    const filtered = list.filter((x) => x !== k);
    if (filtered.length === 0) tagMap.delete(key);
    else tagMap.set(key, filtered);
  };
  const ensureWindow = (endExclusive: number): void => {
    while (nextIndexK < endExclusive) {
      insertK(nextIndexK);
      nextIndexK++;
    }
  };
  const markMatched = (k: number): void => {
    removeK(k);
    consumed.add(k);
    if (k > maxMatchedK) maxMatchedK = k;
    const minKeep = Math.max(0, k - lookahead);
    while (baseK < minKeep) {
      consumed.delete(baseK);
      removeK(baseK);
      baseK++;
    }
    while (consumed.has(baseK)) {
      consumed.delete(baseK);
      baseK++;
    }
    ensureWindow(Math.max(k + 1 + lookahead, baseK + lookahead));
  };

  ensureWindow(lookahead);

  for (const r of params.ledgerRecords) {
    if (r.kind === "deposit") {
      const cands = tagMap.get(vtKey(r.memo21));
      if (!cands) continue;
      for (const k of [...cands]) {
        if (knownAssets && knownAssets.length > 0) {
          const dec = decodeDepositMemo(chSs, recipientPkKb, r.cm0, r.memo21, knownAssets, false);
          if (!dec) continue;
          markMatched(k);
          payments.push({ epoch: activeEpoch, counter: k, bidx: r.bidx, slot: 0, kind: "deposit", amount: dec.amount, assetId: dec.assetId });
          break;
        } else {
          markMatched(k);
          payments.push({ epoch: activeEpoch, counter: k, bidx: r.bidx, slot: 0, kind: "deposit" });
          break;
        }
      }
    } else if (r.kind === "transact") {
      for (let slot = 0; slot < r.nOut; slot++) {
        const memo = r.memos[slot];
        const cands = tagMap.get(vtKey(memo));
        if (!cands) continue;
        for (const k of [...cands]) {
          if (knownAssets && knownAssets.length > 0) {
            const dec = decodeTxMemoBody(chSs, r.nf0, slot, recipientPkKb, r.cms[slot], memo, knownAssets);
            if (!dec) continue;
            markMatched(k);
            payments.push({ epoch: activeEpoch, counter: k, bidx: r.bidx, slot, kind: "transact", amount: dec.amount, assetId: dec.assetId });
            break;
          } else {
            markMatched(k);
            payments.push({ epoch: activeEpoch, counter: k, bidx: r.bidx, slot, kind: "transact" });
            break;
          }
        }
      }
    }
  }

  return {
    established: true,
    activeEpoch,
    establishedEpochs,
    channelSecret: chSs,
    ciphertext: active.ciphertext,
    nextCounter: maxMatchedK + 1,
    nextRotationEpoch: activeEpoch + 1,
    payments,
  };
}

/**
 * Prepare the next outgoing Contact Channel payment from seed + synced `gMA` state.
 *
 * Guarantees a deterministic `kemCiphertext` is NEVER duplicated on `KemPage`:
 * - First contact (`!established`): returns `needsKem: true, epoch: 0, counter: 0, kemCiphertext`.
 * - Repeat contact (`established && !rotate`): returns `needsKem: false, epoch: activeEpoch, counter: nextCounter` (`0 B` KEM).
 * - Key rotation (`established && rotate`): returns `needsKem: true, epoch: activeEpoch + 1, counter: 0, kemCiphertext`.
 */
export function prepareNextOutgoingContactChannel(params: {
  senderSeed: Uint8Array;
  recipientSpendPk: Uint8Array;
  recipientXwingPk: Uint8Array;
  kemEntries: readonly KemEntry[];
  ledgerRecords: readonly LedgerRecord[];
  knownAssets?: DigestKb[];
  rotate?: boolean;
  maxEpochs?: number;
  lookahead?: number;
}): PreparedOutgoingContactChannel {
  const rec = recoverOutgoingContactChannel(params);
  if (!rec.established) {
    return {
      needsKem: true,
      epoch: 0,
      channelSecret: rec.channelSecret,
      kemCiphertext: rec.ciphertext,
      counter: 0,
      rotated: false,
    };
  }
  if (!params.rotate) {
    return {
      needsKem: false,
      epoch: rec.activeEpoch!,
      channelSecret: rec.channelSecret,
      counter: rec.nextCounter,
      rotated: false,
    };
  }
  const nextEpoch = rec.nextRotationEpoch;
  const fresh = deriveDeterministicContactChannel(
    params.senderSeed,
    params.recipientSpendPk,
    params.recipientXwingPk,
    nextEpoch,
  );
  return {
    needsKem: true,
    epoch: nextEpoch,
    channelSecret: fresh.channelSecret,
    kemCiphertext: fresh.ciphertext,
    counter: 0,
    rotated: true,
  };
}

export class ContactChannelBook {
  private readonly entries = new Map<string, SavedContactChannel>();

  constructor(initial: readonly SavedContactChannel[] = []) {
    for (const e of initial) {
      if (/^[0-9a-f]{64}$/i.test(e.spendPkHex) && /^[0-9a-f]{64}$/i.test(e.channelSsHex)) {
        this.entries.set(e.spendPkHex.toLowerCase(), {
          ...e,
          spendPkHex: e.spendPkHex.toLowerCase(),
          channelSsHex: e.channelSsHex.toLowerCase(),
          nextCounter: Math.max(0, Math.trunc(e.nextCounter)),
        });
      }
    }
  }

  get(spendPkHex: string): SavedContactChannel | undefined {
    return this.entries.get(spendPkHex.toLowerCase());
  }

  getChannelBytes(spendPkHex: string): { channelSs: Uint8Array; counter: number; entry: SavedContactChannel } | null {
    const entry = this.get(spendPkHex);
    if (!entry) return null;
    return {
      channelSs: hexToBytes(entry.channelSsHex),
      counter: entry.nextCounter,
      entry,
    };
  }

  save(params: {
    spendPkHex: string;
    channelSs: Uint8Array;
    nextCounter?: number;
    epoch?: number;
    seedRecoverable?: boolean;
    address?: string;
    label?: string;
    nowMs?: number;
  }): SavedContactChannel {
    const key = params.spendPkHex.toLowerCase();
    const now = params.nowMs ?? Date.now();
    const prev = this.entries.get(key);
    const entry: SavedContactChannel = {
      spendPkHex: key,
      channelSsHex: bytesToHex(params.channelSs),
      nextCounter: params.nextCounter ?? prev?.nextCounter ?? 1,
      epoch: params.epoch ?? prev?.epoch,
      seedRecoverable: params.seedRecoverable ?? prev?.seedRecoverable,
      address: params.address ?? prev?.address,
      label: params.label ?? prev?.label,
      createdAtMs: prev?.createdAtMs ?? now,
      updatedAtMs: now,
    };
    this.entries.set(key, entry);
    return entry;
  }

  /**
   * Recover an outgoing Contact Channel directly from master seed + synced `gMA` state
   * and persist it into this book (zero encrypted backup required).
   */
  recoverFromSeed(params: {
    senderSeed: Uint8Array;
    recipientSpendPk: Uint8Array;
    recipientXwingPk: Uint8Array;
    kemEntries: readonly KemEntry[];
    ledgerRecords: readonly LedgerRecord[];
    knownAssets?: DigestKb[];
    address?: string;
    label?: string;
    nowMs?: number;
  }): RecoveredOutgoingContactChannel {
    const rec = recoverOutgoingContactChannel(params);
    if (rec.established) {
      this.save({
        spendPkHex: bytesToHex(params.recipientSpendPk),
        channelSs: rec.channelSecret,
        nextCounter: rec.nextCounter,
        epoch: rec.activeEpoch,
        seedRecoverable: true,
        address: params.address,
        label: params.label,
        nowMs: params.nowMs,
      });
    }
    return rec;
  }

  advanceCounter(spendPkHex: string, nowMs = Date.now()): number {
    const key = spendPkHex.toLowerCase();
    const prev = this.entries.get(key);
    if (!prev) throw new Error(`Unknown contact channel ${key}`);
    const next = prev.nextCounter + 1;
    this.entries.set(key, { ...prev, nextCounter: next, updatedAtMs: nowMs });
    return next;
  }

  remove(spendPkHex: string): boolean {
    return this.entries.delete(spendPkHex.toLowerCase());
  }

  list(): SavedContactChannel[] {
    return Array.from(this.entries.values()).sort((a, b) => b.updatedAtMs - a.updatedAtMs);
  }

  toJSON(): SavedContactChannel[] {
    return this.list();
  }

  static fromJSON(raw: unknown): ContactChannelBook {
    if (!Array.isArray(raw)) return new ContactChannelBook();
    return new ContactChannelBook(raw as SavedContactChannel[]);
  }
}

// =============================================================================
// 3. One-Way Escrow Payout & Private Card Funding Builders (ZERO program changes!)
// =============================================================================

export function buildSplTransferCheckedData(amount: bigint, decimals: number): Uint8Array {
  if (amount <= 0n) throw new RangeError("TransferChecked amount must be > 0");
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
    throw new RangeError(`Invalid SPL token decimals: ${decimals}`);
  }
  const out = new Uint8Array(10);
  out[0] = 12; // SPL Token / Token-2022 TransferChecked discriminator
  new DataView(out.buffer).setBigUint64(1, amount, true);
  out[9] = decimals;
  return out;
}

export function buildSystemTransferData(lamports: bigint): Uint8Array {
  if (lamports <= 0n) throw new RangeError("System transfer lamports must be > 0");
  const out = new Uint8Array(12);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 2, true); // SystemInstruction::Transfer
  dv.setBigUint64(4, lamports, true);
  return out;
}

export interface PrepareOneWayEscrowPayoutParams {
  wallet: AudrenWallet;
  mint: string;
  decimals: number;
  tokenProgramId?: string;
  /**
   * When `true` (only valid for `WSOL_MINT`), `0x0A ExecViaEscrow` atomically unwraps `amount`
   * from Vault WSOL to native SOL on the escrow shard and executes `SystemInstruction::Transfer`
   * straight to `destinationAddress` (works even for a 0-SOL native wallet!), keeping private change in the Vault.
   * When `false` (default for USDC / SPL tokens / Card ATA funding), executes SPL `TransferChecked`
   * from the shard's escrow ATA to `destinationAta` (or the canonical ATA of `destinationAddress`).
   */
  nativeSolOut?: boolean;
  /** Recipient public wallet OR Card PDA (used as native SOL target or canonical ATA owner). */
  destinationAddress: string;
  /** Explicit SPL destination token account (optional; defaults to canonical ATA of `destinationAddress`). */
  destinationAta?: string;
  /** Exact public amount to deliver to `destinationAddress` / Card ATA. */
  amount: bigint;
  /** Explicit relay/network token fee (`0n` for direct self-pay). */
  feeAmt?: bigint;
  feeAta?: string;
  shard?: number;
  ledgerSeq: number;
  executor: string;
  ticket: string;
  ticketOwner: string;
  inputs: [WasmInputWitness, WasmInputWitness];
  cmTree: CommitmentTree;
  imt: IndexedNullifierTree;
  /** Optional Token-2022 transfer fee basis points (`0..10_000`) for exact double-hop calculation! */
  transferFeeBps?: number;
  /** Optional Token-2022 transfer fee maximum atomic units per hop. */
  transferFeeMax?: bigint;
  /** Set true if the mint has an active Token-2022 TransferHook (must pass `routerHookAccounts` or use Full Exit). */
  hasTransferHook?: boolean;
  /** Optional extra accounts required by a Token-2022 TransferHook during the router transfer. */
  routerHookAccounts?: AccountMeta[];
  /** Optional payer for `setupInstructions` (defaults to `executor`). */
  ataPayer?: string;
  mode?: number;
  flags2?: number;
  programId?: string;
}

export interface PreparedOneWayEscrowPayout {
  shard: number;
  escrowAddress: string;
  escrowInAta: string;
  destinationTokenOrWallet: string;
  /** Gross amount debited from Vault into Escrow (`pubOut`). */
  grossVaultOut: bigint;
  /** Exact amount forwarded by `escrow -> recipient` after first-hop Token-2022 transfer fee (equals `amount` for Classic SPL). */
  routerTransferAmount: bigint;
  /** Exact net amount credited to recipient after second-hop Token-2022 transfer fee (equals `amount` for Classic SPL). */
  recipientNetAmount: bigint;
  privateChange: bigint;
  feeAmt: bigint;
  flags: number;
  flags2: number;
  header183: Uint8Array;
  ctxHash: Uint8Array;
  routerProgramId: string;
  routerIxData: Uint8Array;
  routerAccounts: AccountMeta[];
  /** Typed ATA specs to pass to `gateway.relayVault({ ensureAtas })` for atomic post-verify creation. */
  ensureAtas: GatewayEnsureAtaSpec[];
  /** Idempotent `CreateAssociatedTokenAccountIdempotent` instructions for Direct Self-Pay callers. */
  setupInstructions: SolanaInstruction[];
  proveParams: WasmJoinSplitRequest;
  buildSettlementIx(proved: WasmJoinSplitResult): SolanaInstruction;
}

/**
 * Prepare a one-way `0x0A ExecViaEscrow` (`ESCROW_FLAGS.ZERO_OUTPUT`) public payout OR
 * Spending Card load with exact private change returned to the sender's Vault — ZERO program changes!
 */
export function prepareOneWayEscrowPayout(
  params: PrepareOneWayEscrowPayoutParams,
): PreparedOneWayEscrowPayout {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const tokenProg = params.tokenProgramId ?? SPL_TOKEN_PROGRAM_ID;
  const nativeSolOut = Boolean(params.nativeSolOut);
  if (nativeSolOut && params.mint !== WSOL_MINT) {
    throw new Error("nativeSolOut is only supported for WSOL_MINT");
  }
  const feeAmt = params.feeAmt ?? 0n;
  if (feeAmt > 0n && !params.feeAta) {
    throw new Error("feeAta is required when feeAmt > 0");
  }
  const totalIn = params.inputs[0].amount + params.inputs[1].amount;
  const required = params.amount + feeAmt;
  if (totalIn < required) {
    throw new Error(`Insufficient selected notes (${totalIn}) for amount (${params.amount}) + fee (${feeAmt})`);
  }
  const privateChange = totalIn - required;
  const shard = params.shard ?? 0;
  const esc = escrowPda(pid, shard);
  const vaultAuth = vaultAuthPda(pid).address;
  const vaultInAta = associatedTokenAddress(vaultAuth, params.mint, tokenProg).address;
  const escrowInAta = associatedTokenAddress(esc.address, params.mint, tokenProg).address;
  const assetId = deriveAssetIdKb(params.mint);

  // Derive deterministic nullifier #0 for private change memo encryption (must match input #0).
  const in0 = params.inputs[0];
  const in0Cm = in0.isDummy
    ? zeroDigestAt(0)
    : params.cmTree.get(0, BigInt(in0.leafIdx));
  const nf0 = computeNullifierKb(params.wallet.view.nk, in0Cm, in0.leafIdx);
  const chgEnc = encodeTxMemo(
    params.wallet.view.selfSs,
    nf0,
    0,
    params.wallet.view.spendPk,
    assetId,
    privateChange,
  );

  const flags =
    ESCROW_FLAGS.ZERO_OUTPUT |
    (nativeSolOut ? ESCROW_FLAGS.NATIVE_SOL_IN : 0) |
    (feeAmt > 0n ? ESCROW_FLAGS.HAS_FEE : 0);
  const flags2 = params.flags2 ?? (ESCROW_FLAGS2.NEXT_LEDGER | ESCROW_FLAGS2.KEEP_BUFFER_OPEN);

  const header183 = buildExecViaEscrowHeader183({
    outFee: 0n,
    minOut: 0n,
    outAsset: digestToBytes(assetId),
    chgMemo13: chgEnc.memo,
  });

  let routerProgramId: string;
  let routerIxData: Uint8Array;
  let routerAccounts: AccountMeta[];
  let destinationTokenOrWallet: string;
  let routerTransferAmount = params.amount;
  let recipientNetAmount = params.amount;
  const ensureAtas: GatewayEnsureAtaSpec[] = [];
  const setupInstructions: SolanaInstruction[] = [];
  const ataPayer = params.ataPayer ?? params.executor;

  if (nativeSolOut) {
    destinationTokenOrWallet = params.destinationAddress;
    routerProgramId = SYSTEM_PROGRAM_ID;
    routerIxData = buildSystemTransferData(params.amount);
    routerAccounts = [
      { pubkey: esc.address, isSigner: false, isWritable: true },
      { pubkey: params.destinationAddress, isSigner: false, isWritable: true },
    ];
  } else {
    if (params.hasTransferHook && (!params.routerHookAccounts || params.routerHookAccounts.length === 0)) {
      throw new Error(
        "Token-2022 mints with an active TransferHook require resolved routerHookAccounts for partial escrow payouts; use Full Exit (0x0B) or pass routerHookAccounts.",
      );
    }
    const feeBps = params.transferFeeBps ?? 0;
    const feeMax = params.transferFeeMax;
    const firstHopFee = computeToken2022TransferFee(params.amount, feeBps, feeMax);
    routerTransferAmount = params.amount - firstHopFee;
    if (routerTransferAmount <= 0n) {
      throw new Error("Transfer amount is fully consumed by the Token-2022 transfer fee on the first hop.");
    }
    const secondHopFee = computeToken2022TransferFee(routerTransferAmount, feeBps, feeMax);
    recipientNetAmount = routerTransferAmount - secondHopFee;

    destinationTokenOrWallet =
      params.destinationAta ?? associatedTokenAddress(params.destinationAddress, params.mint, tokenProg).address;
    routerProgramId = tokenProg;
    routerIxData = buildSplTransferCheckedData(routerTransferAmount, params.decimals);
    routerAccounts = [
      { pubkey: escrowInAta, isSigner: false, isWritable: true },
      { pubkey: params.mint, isSigner: false, isWritable: false },
      { pubkey: destinationTokenOrWallet, isSigner: false, isWritable: true },
      // Note: `escrow` is writable at fixed account #5 of `0x0A ExecViaEscrow`, so Solana runtime marks
      // every occurrence writable (`a.is_writable() == true`) when computing `zero_out_h` on-chain!
      { pubkey: esc.address, isSigner: false, isWritable: true },
      ...(params.routerHookAccounts ?? []),
    ];

    ensureAtas.push({ owner: esc.address, mint: params.mint, tokenProgram: tokenProg });
    setupInstructions.push(
      buildCreateAtaIdempotentIx({ payer: ataPayer, owner: esc.address, mint: params.mint, tokenProgramId: tokenProg })
        .instruction,
    );
    if (!params.destinationAta) {
      ensureAtas.push({ owner: params.destinationAddress, mint: params.mint, tokenProgram: tokenProg });
      setupInstructions.push(
        buildCreateAtaIdempotentIx({
          payer: ataPayer,
          owner: params.destinationAddress,
          mint: params.mint,
          tokenProgramId: tokenProg,
        }).instruction,
      );
    }
  }

  const ctxHash = computeEscrowCtxHash(
    flags,
    header183,
    feeAmt > 0n ? params.feeAta : undefined,
    new Uint8Array(0),
    undefined,
    routerProgramId,
    routerIxData,
    routerAccounts,
  );

  const proveParams: WasmJoinSplitRequest = {
    mode: params.mode ?? 2, // SW_MODE.SW128_DB
    spendSk: params.wallet.spendSk,
    txAssetId: assetId,
    cmRoot: params.cmTree.root(),
    inputs: params.inputs,
    outputs: [
      { recipientPk: chgEnc.stealth, amount: privateChange, blind: chgEnc.rawBlind },
      { recipientPk: params.wallet.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
      { recipientPk: params.wallet.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
    ],
    pubOut: params.amount,
    fee: feeAmt,
    ctxHash,
  };

  return {
    shard,
    escrowAddress: esc.address,
    escrowInAta,
    destinationTokenOrWallet,
    grossVaultOut: params.amount,
    routerTransferAmount,
    recipientNetAmount,
    privateChange,
    feeAmt,
    flags,
    flags2,
    header183,
    ctxHash,
    routerProgramId,
    routerIxData,
    routerAccounts,
    ensureAtas,
    setupInstructions,
    proveParams,
    buildSettlementIx(proved: WasmJoinSplitResult): SolanaInstruction {
      const piNf0 = proved.pubInputsBytes.subarray(32, 64);
      const piNf1 = proved.pubInputsBytes.subarray(64, 96);
      const [w0, w1] = params.imt.preparePair(piNf0, piNf1);
      return createExecViaEscrowIx({
        executor: params.executor,
        ticket: params.ticket,
        ticketOwner: params.ticketOwner,
        shard,
        vaultIn: vaultInAta,
        escrowIn: escrowInAta,
        mintIn: params.mint,
        tokenProgIn: tokenProg,
        vaultOutOrDst: vaultInAta,
        escrowOut: escrowInAta,
        mintOut: params.mint,
        tokenProgOut: tokenProg,
        feeAta: params.feeAta ?? vaultInAta,
        nf0: piNf0,
        ledgerSeq: params.ledgerSeq,
        flags,
        flags2,
        header183,
        imtWitness0: w0,
        imtWitness1: w1,
        routerProgramId,
        routerAccounts,
        routerIxData,
        programId: pid,
      });
    },
  };
}

// =============================================================================
// 4. Intelligent Payment Route Planner (visibility-first, never downgrades privacy!)
// =============================================================================

export type PaymentIntent = "private_recipient" | "public_payout" | "everyday_card";

export type PlannedRouteKind =
  | "transact_repeat_channel"
  | "transact_first_contact"
  | "full_exit"
  | "one_way_escrow_payout"
  | "fund_card_then_tap"
  | "consolidate_first"
  | "blocked"
  | "insufficient_balance";

export type PrivacyVisibility =
  | "fully_shielded"
  | "public_payout_private_change"
  | "public_full_exit"
  | "public_card_taps_private_vault";

export interface PaymentPlan {
  route: PlannedRouteKind;
  visibility: PrivacyVisibility;
  estimatedTxCount: number;
  selection: NoteSelectionResult;
  /** Number of X-Wing capsules required (0 for saved contact / payout / exit, 1 for first contact). */
  kemCount: 0 | 1;
  /** True when a Full Exit (`0x0B`) deducts the relay fee directly from the exited note(s) (`pub_out = note_sum - fee`). */
  feeDeductedFromExit?: boolean;
  summary: string;
  privacyNote: string;
  alternativeHint?: string;
}

export function planPaymentRoute(params: {
  intent: PaymentIntent;
  mint: string;
  amount: bigint;
  feeAtomic?: bigint;
  notes: readonly RecoveredNote[];
  hasSavedContactChannel?: boolean;
  expectedPurchaseCount?: number;
  cardAlreadyFunded?: boolean;
  poolPauseState?: number;
  /** Token program owning `mint` (defaults to Classic SPL; Token-2022 mints are ineligible for Spending Cards). */
  tokenProgramId?: string;
  /** Optional on-chain `VaultGuard.max_single_tx` ceiling for `mint` (blocks Full Exit / escrow if exceeded). */
  vaultGuardMaxSingleTx?: bigint;
  /** Optional remaining capacity in the current fixed 150-slot `VaultGuard` window for `mint`. */
  vaultGuardWindowRemaining?: bigint;
}): PaymentPlan {
  const paused = params.poolPauseState ?? PAUSE_STATE.OPEN;
  const isToken2022 = Boolean(params.tokenProgramId && params.tokenProgramId !== SPL_TOKEN_PROGRAM_ID);
  const emptySelection: NoteSelectionResult = {
    ok: false,
    needsConsolidation: false,
    totalBalance: 0n,
    maxTwoNoteAmount: 0n,
    shortfall: 0n,
  };

  // Rule 0: Emergency HARD FREEZE blocks ALL Vault deposits, merges, transfers, escrow payouts, AND exits on-chain!
  // Check BEFORE any note reads/selection so fragmented wallets never get told to approve a merge that will fail on-chain.
  // Note: Already-funded Spending Cards (`0x13 CardPay`) operate on their own LMS account without a pool pause check.
  if (paused >= PAUSE_STATE.HARD_FREEZE) {
    if (params.intent === "everyday_card" && params.cardAlreadyFunded && !isToken2022) {
      const purchases = Math.max(1, params.expectedPurchaseCount ?? 1);
      return {
        route: "fund_card_then_tap",
        visibility: "public_card_taps_private_vault",
        estimatedTxCount: purchases,
        selection: emptySelection,
        kemCount: 0,
        summary: `Pay directly from your funded Spending Card (${purchases} × 1 TX; already-funded Cards keep working even during Vault hard freeze).`,
        privacyNote:
          "Card taps and amounts are public on Solana, while your main shielded Vault stays completely unlinked.",
      };
    }
    return {
      route: "blocked",
      visibility: "fully_shielded",
      estimatedTxCount: 0,
      selection: emptySelection,
      kemCount: 0,
      summary:
        "Pool is in emergency hard freeze (PAUSE_HARD_FREEZE = 2): all Vault transfers, merges, swaps, and exits are blocked until governance reopens or lowers to soft pause (PAUSE_SOFT = 1).",
      privacyNote: "No transaction prepared; your shielded notes remain untouched in custody.",
    };
  }

  // Rule 0b: Soft Pause (`PAUSE_SOFT = 1`) pauses private sends, card funding, escrow payouts, and merges.
  // - Already-funded Spending Cards (`0x13 CardPay`) have NO pool pause check and remain usable!
  // - Exact-note `0x0B Full Exit` remains open!
  if (paused === PAUSE_STATE.SOFT) {
    if (params.intent === "private_recipient") {
      return {
        route: "blocked",
        visibility: "fully_shielded",
        estimatedTxCount: 0,
        selection: emptySelection,
        kemCount: 0,
        summary:
          "Pool is in soft-pause mode (PAUSE_SOFT = 1): private transfers and note merges are paused. Switch to Exit to withdraw whole notes directly.",
        privacyNote: "Full exits remain open on-chain during soft pause; private sends resume once governance unpauses.",
      };
    }
    if (params.intent === "everyday_card") {
      if (params.cardAlreadyFunded) {
        const purchases = Math.max(1, params.expectedPurchaseCount ?? 1);
        return {
          route: "fund_card_then_tap",
          visibility: "public_card_taps_private_vault",
          estimatedTxCount: purchases,
          selection: emptySelection,
          kemCount: 0,
          summary: `Pay directly from your funded Spending Card (${purchases} × 1 TX; already-funded Cards keep working during Vault soft pause).`,
          privacyNote:
            "Card taps and amounts are public on Solana, while your main shielded Vault stays completely unlinked.",
        };
      }
      return {
        route: "blocked",
        visibility: "fully_shielded",
        estimatedTxCount: 0,
        selection: emptySelection,
        kemCount: 0,
        summary:
          "Pool is in soft-pause mode (PAUSE_SOFT = 1): funding a new Spending Card via escrow is paused. Already-funded Cards and exact-note Full Exits remain open.",
        privacyNote: "Full exits remain open on-chain during soft pause; card funding resumes once governance unpauses.",
      };
    }
  }

  // Rule 0c: An already-funded Spending Card (`0x13 CardPay`) operates on its own LMS account and does NOT depend on
  // Vault notes or pool pause state — handle it BEFORE Vault note selection in ALL pool states (Open / Soft / Hard Freeze)!
  if (params.intent === "everyday_card" && params.cardAlreadyFunded) {
    const purchases = Math.max(1, params.expectedPurchaseCount ?? 1);
    return {
      route: "fund_card_then_tap",
      visibility: "public_card_taps_private_vault",
      estimatedTxCount: purchases,
      selection: emptySelection,
      kemCount: 0,
      summary: `Pay directly from your funded Spending Card (${purchases} × 1 TX, base Solana network fee per tap).`,
      privacyNote:
        "Card taps and amounts are public on Solana, while your main shielded Vault stays completely unlinked.",
    };
  }

  const assetId = deriveAssetIdKb(params.mint);
  const fee = params.feeAtomic ?? 0n;
  const totalNeeded = params.amount + fee;
  let selection = selectSpendableNotes(params.notes, assetId, totalNeeded);

  // For public exits (`0x0B Exit`), exact-note matching checks BOTH:
  //   1. Exact net match (`note_sum === amount + fee`, so recipient receives `amount` and gateway receives `fee`), AND
  //   2. Exact gross note match (`note_sum === amount` with `amount > fee`, so relay fee is deducted directly from the exit: `pub_out = amount - fee`).
  // Check exact gross match even when additional notes exist (e.g. `[100, 20]` withdrawing `100` with fee `1` -> Full Exit of `[100]`, keeping `[20]` untouched!).
  let feeDeductedFromExit = false;
  if (params.intent === "public_payout" && fee > 0n && params.amount > fee && !(selection.ok && selection.exactMatch)) {
    const grossSel = selectSpendableNotes(params.notes, assetId, params.amount);
    if (grossSel.ok && grossSel.exactMatch) {
      selection = grossSel;
      feeDeductedFromExit = true;
    }
  }

  if (!selection.ok) {
    if (selection.needsConsolidation) {
      if (paused === PAUSE_STATE.SOFT) {
        return {
          route: "blocked",
          visibility: "fully_shielded",
          estimatedTxCount: 0,
          selection,
          kemCount: 0,
          summary:
            "Pool is in soft-pause mode (PAUSE_SOFT = 1): note consolidation requires Transact (paused). Withdraw one or two whole notes at a time via Full Exit instead.",
          privacyNote: "Individual whole-note exits remain open during soft pause.",
        };
      }
      return {
        route: "consolidate_first",
        visibility: "fully_shielded",
        estimatedTxCount: 10,
        selection,
        kemCount: 0,
        summary:
          "Your balance is spread across 3+ notes. Approve one private merge of your two largest notes first.",
        privacyNote:
          "Audren never runs background consolidation without your consent because merging consumes a proof upload.",
      };
    }
    return {
      route: "insufficient_balance",
      visibility: "fully_shielded",
      estimatedTxCount: 0,
      selection,
      kemCount: 0,
      summary: `Insufficient shielded balance (short by ${selection.shortfall} atomic units including estimated fee).`,
      privacyNote: "No transaction prepared.",
    };
  }

  // Rule 1: A requested private recipient transfer is NEVER downgraded to a public Card payment!
  if (params.intent === "private_recipient") {
    const repeat = Boolean(params.hasSavedContactChannel);
    return {
      route: repeat ? "transact_repeat_channel" : "transact_first_contact",
      visibility: "fully_shielded",
      estimatedTxCount: 10,
      selection,
      kemCount: repeat ? 0 : 1,
      summary: repeat
        ? "Repeat private transfer over saved contact channel (13 B memo, zero X-Wing capsule — skips first-contact handshake storage cost)."
        : "First-contact private transfer with 1,120 B post-quantum X-Wing handshake (future transfers to this contact skip the capsule while saved).",
      privacyNote:
        fee > 0n
          ? "Recipient, transfer amount, and private change stay hidden on Solana; because a token relay fee is paid on-chain, the asset mint, fee amount, and relay fee account are public."
          : "Recipient, asset, amount, and private change remain hidden on Solana; only transaction timing and fee payer stay public.",
    };
  }

  // Rule 2: Public payout or everyday recurring purchases (Spending Cards support Classic SPL tokens only!).
  const purchases = Math.max(1, params.expectedPurchaseCount ?? 1);
  if (params.intent === "everyday_card" && isToken2022) {
    return {
      route: "blocked",
      visibility: "fully_shielded",
      estimatedTxCount: 0,
      selection,
      kemCount: 0,
      summary:
        "Everyday Spending Cards support Classic SPL tokens only (Token-2022 assets stay in your Private Vault and can exit via Full Exit or one-way escrow).",
      privacyNote: "No transaction prepared; your Token-2022 notes remain shielded in your Vault.",
    };
  }
  if ((params.intent === "everyday_card" || (purchases >= 2 && paused === PAUSE_STATE.OPEN)) && !isToken2022) {
    if (params.cardAlreadyFunded) {
      return {
        route: "fund_card_then_tap",
        visibility: "public_card_taps_private_vault",
        estimatedTxCount: purchases,
        selection,
        kemCount: 0,
        summary: `Pay directly from your funded Spending Card (${purchases} × 1 TX, base Solana network fee per tap).`,
        privacyNote:
          "Card taps and amounts are public on Solana, while your main shielded Vault stays completely unlinked.",
      };
    }
    return {
      route: "fund_card_then_tap",
      visibility: "public_card_taps_private_vault",
      estimatedTxCount: 10 + purchases,
      selection,
      kemCount: 0,
      summary: `Load your Spending Card once via private escrow (keeping exact private change in your Vault), then pay in 1 TX per tap.`,
      privacyNote:
        "Card funding and taps are public on Solana; your Vault balance and private change remain hidden.",
      alternativeHint:
        purchases === 1
          ? "For a single one-off public payment, paying directly via one-way escrow uses 2 fewer transactions than loading and closing a Card."
          : undefined,
    };
  }

  // Rule 3: Single public payout -> exact note match uses Full Exit (works even under PAUSE_SOFT within VaultGuard caps!);
  // partial amount requires One-Way Escrow Payout (blocked under PAUSE_SOFT!).
  if (selection.exactMatch) {
    const exitGross = selection.totalSelected;
    if (
      (params.vaultGuardMaxSingleTx !== undefined && params.vaultGuardMaxSingleTx > 0n && exitGross > params.vaultGuardMaxSingleTx) ||
      (params.vaultGuardWindowRemaining !== undefined && exitGross > params.vaultGuardWindowRemaining)
    ) {
      return {
        route: "blocked",
        visibility: "public_full_exit",
        estimatedTxCount: 0,
        selection,
        kemCount: 0,
        summary:
          paused === PAUSE_STATE.SOFT
            ? "Whole-note Full Exit exceeds this asset's active VaultGuard cap (single-tx or fixed 150-slot window), and partial withdrawals are blocked during PAUSE_SOFT until governance lifts pause or raises the cap."
            : "This withdrawal exceeds the asset's active VaultGuard cap (single-tx or fixed 150-slot window). Split the note or wait for the 150-slot window reset.",
        privacyNote: "No transaction prepared; your shielded notes remain untouched in custody.",
      };
    }
    return {
      route: "full_exit",
      visibility: "public_full_exit",
      estimatedTxCount: 9,
      selection,
      kemCount: 0,
      feeDeductedFromExit,
      summary: feeDeductedFromExit
        ? "Exact note match: uses atomic Full Exit with the relay fee deducted from the exit payout (supports native SOL unwrap to a 0-SOL wallet, subject to per-mint VaultGuard caps)."
        : "Exact note match: uses atomic Full Exit (supports native SOL unwrap to a 0-SOL wallet, zero private change needed, subject to per-mint VaultGuard caps).",
      privacyNote:
        "Destination address and withdrawal amount are public on Solana; sender history stays unlinked.",
    };
  }

  if (paused === PAUSE_STATE.SOFT) {
    return {
      route: "blocked",
      visibility: "fully_shielded",
      estimatedTxCount: 0,
      selection,
      kemCount: 0,
      summary:
        "Pool is in soft-pause mode (PAUSE_SOFT = 1): partial withdrawals with private change require escrow (paused). Enter a whole note amount within per-mint VaultGuard caps (or leave blank) to withdraw via Full Exit.",
      privacyNote: "Whole-note Full Exits remain open on-chain during soft pause within per-mint VaultGuard limits.",
    };
  }

  return {
    route: "one_way_escrow_payout",
    visibility: "public_payout_private_change",
    estimatedTxCount: 10,
    selection,
    kemCount: 0,
    summary:
      "Partial public payout via one-way escrow: routes the requested amount out of your Vault (before any Token-2022 transfer-fee withholding) and keeps your remainder as a fresh private note.",
    privacyNote:
      "Public payout amount and recipient are visible on Solana; your remaining Vault balance stays private.",
    alternativeHint:
      "Planning 2+ everyday purchases? Load a Spending Card once to drop each subsequent purchase to 1 TX (base Solana network fee).",
  };
}

// =============================================================================
// 5. Actionable On-Chain Error & Guard Translator (all 25 AudrenError codes!)
// =============================================================================

export interface ExplainedAudrenError {
  code?: number;
  name: string;
  title: string;
  explanation: string;
  nextAction: string;
  retryable: boolean;
}

const ERROR_CATALOG: Record<number, Omit<ExplainedAudrenError, "code">> = {
  [AUDREN_ERROR.InvalidInstruction]: {
    name: "InvalidInstruction",
    title: "Unsupported instruction",
    explanation: "The Solana program rejected an unrecognized instruction tag or payload length.",
    nextAction: "Ensure your client/SDK matches Audren PROTOCOL_VERSION = 1.",
    retryable: false,
  },
  [AUDREN_ERROR.Unauthorized]: {
    name: "Unauthorized",
    title: "Unauthorized signer",
    explanation: "The signer is not authorized for this pool governance or ticket action.",
    nextAction: "Confirm the connected wallet or operator signer matches the required authority.",
    retryable: false,
  },
  [AUDREN_ERROR.InvalidAccountOrData]: {
    name: "InvalidAccountOrData",
    title: "Account setup incomplete",
    explanation: "A required PDA, token account, or account length did not match on-chain expectations.",
    nextAction: "Create missing ATAs (idempotently) and verify Pool/Page/Escrow PDAs before retrying.",
    retryable: true,
  },
  [AUDREN_ERROR.InvalidPublicInputs]: {
    name: "InvalidPublicInputs",
    title: "Malformed proof inputs",
    explanation: "Public inputs failed canonical KoalaBear field or asset checks.",
    nextAction: "Re-sync pool state and regenerate the proof locally.",
    retryable: false,
  },
  [AUDREN_ERROR.ProofVerifyFailed]: {
    name: "ProofVerifyFailed",
    title: "Post-quantum proof failed verification",
    explanation: "The SmallWood+GKR verifier rejected the proof against the supplied public inputs.",
    nextAction: "Verify your local WASM prover digest matches the canonical build and retry.",
    retryable: false,
  },
  [AUDREN_ERROR.RootNotFound]: {
    name: "RootNotFound",
    title: "Pool state moved ahead",
    explanation: "The commitment root used for proving fell out of the pool's recent root ring.",
    nextAction: "Refresh live pool state and regenerate the proof against the latest root.",
    retryable: true,
  },
  [AUDREN_ERROR.NullifierAlreadySpent]: {
    name: "NullifierAlreadySpent",
    title: "Note already spent",
    explanation: "One of the selected input notes was already spent on-chain.",
    nextAction: "Re-sync your wallet balance so spent notes are cleared before sending again.",
    retryable: false,
  },
  [AUDREN_ERROR.InvalidImtWitness]: {
    name: "InvalidImtWitness",
    title: "Nullifier tree updated concurrently",
    explanation: "Another transaction inserted into the Depth-30 nullifier tree while this settlement was in flight.",
    nextAction: "Refresh fresh IMT witnesses (no need to regenerate the proof if the ticket is still valid!) and submit settlement.",
    retryable: true,
  },
  [AUDREN_ERROR.TreeFull]: {
    name: "TreeFull",
    title: "Commitment tree capacity reached",
    explanation: "The pool commitment tree reached its maximum bundle capacity.",
    nextAction: "Full exits remain available to withdraw existing notes.",
    retryable: false,
  },
  [AUDREN_ERROR.InvalidTicket]: {
    name: "InvalidTicket",
    title: "Verification ticket invalid",
    explanation: "The proof verification ticket was missing, mismatched, or already consumed.",
    nextAction: "Check your pending operation status before re-uploading to avoid duplicate settlement.",
    retryable: true,
  },
  [AUDREN_ERROR.TicketExpired]: {
    name: "TicketExpired",
    title: "Verification ticket expired",
    explanation: "The 300-slot (~120 s) verification ticket window elapsed before settlement landed.",
    nextAction: "Close the expired ticket to reclaim rent, refresh witnesses, and re-verify.",
    retryable: true,
  },
  [AUDREN_ERROR.ChunkHashMismatch]: {
    name: "ChunkHashMismatch",
    title: "Proof upload chunk corrupted",
    explanation: "The assembled proof buffer did not match the expected SHA-256 hash.",
    nextAction: "Reset the proof buffer and retry chunk upload.",
    retryable: true,
  },
  [AUDREN_ERROR.ChunkDuplicate]: {
    name: "ChunkDuplicate",
    title: "Duplicate proof chunk",
    explanation: "A proof chunk was already uploaded for this buffer session.",
    nextAction: "Continue uploading only missing chunks or proceed directly to verification.",
    retryable: true,
  },
  [AUDREN_ERROR.ContextHashMismatch]: {
    name: "ContextHashMismatch",
    title: "Settlement parameters altered",
    explanation: "The settlement memos, fee account, or destination did not match the proven ctx_hash.",
    nextAction: "Rebuild the settlement instruction from the exact parameters proven by the wallet.",
    retryable: false,
  },
  [AUDREN_ERROR.SlippageOrDustViolation]: {
    name: "SlippageOrDustViolation",
    title: "Slippage or minimum output exceeded",
    explanation: "The DeFi route returned less than minOut or left excess unrefunded dust in escrow.",
    nextAction: "Fetch a fresh quote with appropriate slippage tolerance and retry.",
    retryable: true,
  },
  [AUDREN_ERROR.UnsupportedMintOrAliasing]: {
    name: "UnsupportedMintOrAliasing",
    title: "Mint or account configuration blocked",
    explanation:
      "The Vault accepts any Classic SPL or Token-2022 mint permissionlessly except Token-2022 mints with PermanentDelegate (or aliased custody accounts). Spending Cards accept Classic SPL mints only.",
    nextAction:
      "Use any Classic SPL mint (or a Token-2022 mint without PermanentDelegate in the Vault) with distinct destination token accounts.",
    retryable: false,
  },
  [AUDREN_ERROR.VaultGuardRequiredOrExceeded]: {
    name: "VaultGuardRequiredOrExceeded",
    title: "Pool outflow safety limit exceeded",
    explanation: "This withdrawal or swap exceeds the mint's per-transaction or sliding-window VaultGuard cap.",
    nextAction: "Split the payout into smaller amounts within the active VaultGuard limit, or wait for the sliding window to refill.",
    retryable: true,
  },
  [AUDREN_ERROR.PageRolloverAccountRequired]: {
    name: "PageRolloverAccountRequired",
    title: "Ledger or contact page rollover needed",
    explanation: "The active 10 KB on-chain page is full and requires the next sequential page PDA.",
    nextAction: "Include NEXT_LEDGER / NEXT_KEM flags and the next sequential page PDA (or call OpenPage).",
    retryable: true,
  },
  [AUDREN_ERROR.PageNotReadyToPreopen]: {
    name: "PageNotReadyToPreopen",
    title: "Page not yet at 75% rollover threshold",
    explanation: "Pre-opening the next sequential page is only allowed once the current page reaches 75% fill.",
    nextAction: "No action required — the current page still has plenty of room.",
    retryable: false,
  },
  [AUDREN_ERROR.PoolPaused]: {
    name: "PoolPaused",
    title: "Pool temporarily paused",
    explanation: "Pool governance placed the pool into soft pause or emergency freeze.",
    nextAction: "During soft pause, whole-note Full Exits remain open within each mint's active VaultGuard limits (single-tx and fixed 150-slot window caps).",
    retryable: false,
  },
  [AUDREN_ERROR.TimelockNotReady]: {
    name: "TimelockNotReady",
    title: "Governance timelock still pending",
    explanation: "The queued governance update has not yet reached its activation slot.",
    nextAction: "Wait until the scheduled timelock slot passes.",
    retryable: true,
  },
  [AUDREN_ERROR.ActiveGuardsBlockRenounce]: {
    name: "ActiveGuardsBlockRenounce",
    title: "Active VaultGuards block authority renounce",
    explanation: "Pool authority cannot be renounced while finite mint outflow caps remain active.",
    nextAction: "Disable or uncap finite VaultGuards before renouncing authority.",
    retryable: false,
  },
  [AUDREN_ERROR.InvalidLmsSignature]: {
    name: "InvalidLmsSignature",
    title: "Spending Card hash signature invalid",
    explanation: "The RFC 8554 LMS_H10 signature did not verify against the Card's on-chain root and message.",
    nextAction: "Confirm the Card PDA, destination ATA, amount, and recovery seed match.",
    retryable: false,
  },
  [AUDREN_ERROR.LmsIndexReplayed]: {
    name: "LmsIndexReplayed",
    title: "Spending Card index already used",
    explanation: "That one-time LMS spend index (0..1023) has already been consumed on-chain.",
    nextAction: "Sync the Card account's live on-chain next_q counter (bytes 56..60 of AUDRCARD) and sign with max(next_q, localMinNext).",
    retryable: true,
  },
  [AUDREN_ERROR.InvalidRecoveryPreimage]: {
    name: "InvalidRecoveryPreimage",
    title: "Invalid Card recovery preimage",
    explanation: "The supplied 32-byte recovery secret did not match the Card PDA's recovery_hash.",
    nextAction: "Ensure you are using the exact 32-byte recovery seed and card nonce that created this Card.",
    retryable: false,
  },
};

export function explainAudrenError(err: unknown): ExplainedAudrenError {
  const raw = err instanceof Error ? err.message : typeof err === "number" ? String(err) : String(err ?? "");
  const gwCode =
    err && typeof err === "object" && "code" in err && typeof (err as { code?: unknown }).code === "string"
      ? (err as { code: string }).code
      : undefined;
  const gwStatus =
    err && typeof err === "object" && "status" in err && typeof (err as { status?: unknown }).status === "number"
      ? (err as { status: number }).status
      : undefined;

  if (gwCode === "UNPRICED_MINT") {
    return {
      name: "UnpricedMint",
      title: "Gateway cannot price this token",
      explanation: raw || "This cost-recovery gateway has no live rate to collect relay fees in this token.",
      nextAction: "Switch to Direct Self-Pay (zero gateway needed) or pick a subsidized gateway.",
      retryable: false,
    };
  }
  if (gwCode === "UNSUPPORTED_MINT" || gwCode === "CARD_SPL_ONLY" || gwCode === "MINT_NOT_ALLOWED") {
    return {
      name: gwCode,
      title: gwCode === "CARD_SPL_ONLY" ? "Classic SPL token required for Card" : "Mint not supported by this route",
      explanation: raw || "This mint is blocked by on-chain safety rules or gateway policy.",
      nextAction:
        gwCode === "MINT_NOT_ALLOWED"
          ? "Switch to Direct Self-Pay (zero gateway needed) or pick an open-mint gateway."
          : "Choose a supported Classic SPL or Token-2022 mint without PermanentDelegate.",
      retryable: false,
    };
  }
  if (gwCode === "SOL_PRICE_UNAVAILABLE" || /\bSOL_PRICE_UNAVAILABLE\b/i.test(raw)) {
    return {
      name: "SolPriceUnavailable",
      title: "Live SOL/USD price unavailable",
      explanation: raw || "The gateway could not fetch a live SOL/USD price from its price oracle.",
      nextAction: "Retry shortly, switch to Direct Self-Pay (zero gateway needed), or pick a gateway with static rates.",
      retryable: true,
    };
  }
  if (gwCode === "RPC_UNAVAILABLE" || /\bRPC_UNAVAILABLE\b/i.test(raw)) {
    return {
      name: "RpcUnavailable",
      title: "Solana RPC temporarily unavailable",
      explanation: raw || "The gateway could not reach its Solana RPC endpoint to inspect accounts.",
      nextAction: "Retry in a few seconds, pick another gateway, or switch to Direct Self-Pay.",
      retryable: true,
    };
  }
  if (gwCode === "CARD_ATA_SPONSORSHIP_DISABLED" || /\bCARD_ATA_SPONSORSHIP_DISABLED\b/i.test(raw)) {
    return {
      name: "CardAtaSponsorshipDisabled",
      title: "Recipient token account required for Card tap",
      explanation: raw || "This cost-recovery gateway does not sponsor free recipient token account creation on 0-fee card relays.",
      nextAction: "Create the recipient token account first, switch to Direct Self-Pay, or use a subsidized gateway.",
      retryable: false,
    };
  }
  if (gwCode === "BUFFERS_BUSY" || gwStatus === 503 || /\bBUFFERS_BUSY\b|\bHTTP\s*503\b/i.test(raw)) {
    return {
      name: "GatewayBuffersBusy",
      title: "Gateway proof buffers busy",
      explanation: raw || "All pooled 36 KB proof buffers on this gateway are currently leased.",
      nextAction: "Retry in a few seconds, pick another community gateway, or submit directly without a gateway.",
      retryable: true,
    };
  }
  if (
    gwCode === "RATE_LIMITED" ||
    gwCode === "DAILY_SPONSOR_CAP_REACHED" ||
    gwStatus === 429 ||
    /\bRATE_LIMITED\b|\bDAILY_SPONSOR_CAP_REACHED\b|\bHTTP\s*429\b/i.test(raw)
  ) {
    return {
      name: gwCode === "DAILY_SPONSOR_CAP_REACHED" ? "DailySponsorCapReached" : "RateLimited",
      title: gwCode === "DAILY_SPONSOR_CAP_REACHED" ? "Daily gateway sponsorship cap reached" : "Rate limit reached",
      explanation: raw || "The RPC or gateway temporarily throttled requests.",
      nextAction: "Wait a moment and retry, switch to Direct Self-Pay, or point to your own RPC / gateway URL.",
      retryable: true,
    };
  }
  if (
    gwCode === "FEE_REQUIRED" ||
    gwCode === "INSUFFICIENT_FEE" ||
    gwCode === "INVALID_FEE_ACCOUNT" ||
    gwCode === "QUOTE_OPERATION_MISMATCH" ||
    gwCode === "QUOTE_SCOPE_MISMATCH" ||
    gwCode === "QUOTE_MINT_MISMATCH" ||
    gwStatus === 402
  ) {
    return {
      name: gwCode ?? "GatewayFeeError",
      title: "Gateway quote or fee mismatch",
      explanation: raw || "The settlement fee did not match the gateway's active quote.",
      nextAction: "Refresh the quote and retry, or submit directly via Direct Self-Pay.",
      retryable: true,
    };
  }

  let code: number | undefined;
  if (typeof err === "number" && Number.isInteger(err)) {
    code = err;
  } else {
    const hexMatch = raw.match(/custom program error:\s*0x([0-9a-fA-F]+)/i);
    const decMatch = raw.match(/\bCustom\s*[:(]\s*(\d+)\s*\)?/i) ?? raw.match(/\b(70\d{2})\b/);
    if (hexMatch) code = Number.parseInt(hexMatch[1], 16);
    else if (decMatch) code = Number.parseInt(decMatch[1], 10);
  }
  if (code !== undefined && ERROR_CATALOG[code]) {
    return { code, ...ERROR_CATALOG[code] };
  }
  if (/blockhash|expired|BlockhashNotFound/i.test(raw)) {
    return {
      name: "BlockhashExpired",
      title: "Transaction blockhash expired",
      explanation: "Solana dropped the transaction before it landed.",
      nextAction: "Check pending operation status to ensure it didn't settle, then retry with a fresh blockhash.",
      retryable: true,
    };
  }
  if (/\bUNPRICED_MINT\b|\bHTTP\s*422\b/i.test(raw)) {
    return {
      name: "UnpricedMint",
      title: "Gateway cannot price this token",
      explanation: raw || "This cost-recovery gateway has no live rate to collect relay fees in this token.",
      nextAction: "Switch to Direct Self-Pay (zero gateway needed) or pick a subsidized gateway.",
      retryable: false,
    };
  }
  return {
    name: "UnknownError",
    title: "Transaction or sync error",
    explanation: raw || "An unexpected error occurred.",
    nextAction: "Review the message, verify your connection and balances, and retry.",
    retryable: true,
  };
}

// =============================================================================
// 6. Direct Self-Pay Vault Executor (Zero Gateway, Auto-Seeded Buffer & Rent Reclamation!)
// =============================================================================

export interface DirectSelfPayVaultParams {
  rpc: SolanaRpcClient;
  signer: AnySolanaSigner;
  kind: "transact" | "escrow" | "exit";
  mode: number;
  proofBytes: Uint8Array;
  pubInputsBytes: Uint8Array;
  auxBytes?: Uint8Array;
  /**
   * Callback building the final settlement instruction once `bufferAddress` and `ticketAddress` are known.
   * For `exit`, `ticketAddress` is unused (`""`).
   * Remember to pass `keepBufferOpen: false` (default) so 100% of the `36,048 B` buffer rent returns automatically!
   */
  buildSettlementIx: (ctx: {
    payer: string;
    bufferAddress: string;
    ticketAddress: string;
    tailOffset?: number;
    tailBytes?: Uint8Array;
  }) => SolanaInstruction;
  /** Optional `CreateAssociatedTokenAccountIdempotent` setup instructions prepended atomically to settlement. */
  setupInstructions?: SolanaInstruction[];
  computeUnitLimit?: number;
  priorityFeeLamports?: bigint;
  /** Max Solana transaction wire size in bytes (`4,096` default today; `8,192` SIMD-0742 Jan 2027; `12,288` Feb 2027). */
  maxTxSize?: number;
  /** Transaction format version (`1` = `0x81` default for Ed25519; `2` = `0x82` SIMD-0759 auto-selected for ML-DSA-44). */
  txVersion?: 1 | 2;
  programId?: string;
  /** Optional deterministic <=32-byte seed for `CreateAccountWithSeed` proof buffer recovery across interruptions. */
  bufferSeed?: string;
  /** Invoked BEFORE submitting `CreateAccountWithSeed` so callers can persist the buffer address for crash recovery. */
  onBufferAllocated?: (bufferAddress: string) => void;
  /** Invoked BEFORE submitting `0x08 VerifyAndMintTicket` so callers can persist the ticket PDA for crash recovery. */
  onTicketMinted?: (ticketAddress: string) => void;
  onProgress?: (stage: string) => void;
}

export interface DirectSelfPayVaultResult {
  signatures: string[];
  finalSignature: string;
  slot: number;
  bufferAddress: string;
  uploadTxCount: number;
}

/**
 * Executes a full SmallWood+GKR Vault transaction (`0x09 Transact`, `0x0A ExecViaEscrow`, or fused `0x0B Exit`)
 * 100% directly on Solana with ZERO Gateway:
 * - Creates a temporary deterministic `36,048 B` `CreateAccountWithSeed` buffer atomically with `0x04 InitOrResetBuf`
 * - Streams `0x05 WriteChunk` transactions via Solana Transaction v1 (`0x81`, `4,096 B`)
 * - Verifies & settles with automatic `CreateAssociatedTokenAccountIdempotent` for any missing ATAs
 * - Automatically closes the buffer (`keepBufferOpen = false` or `0x0C CloseProofBuf` on error) so 100% of
 *   the ~0.093 SOL buffer rent returns straight back to `signer`!
 */
export async function executeDirectSelfPayVault(
  params: DirectSelfPayVaultParams,
): Promise<DirectSelfPayVaultResult> {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const payer = params.signer.publicKey;
  const prio = params.priorityFeeLamports ?? 1_000n;
  const payload = params.auxBytes?.length ? concatBytes(params.proofBytes, params.auxBytes) : params.proofBytes;
  const totalLen = payload.length;
  if (totalLen > 36_000) {
    throw new Error(`Proof + aux payload (${totalLen} B) exceeds 36,000 B buffer capacity.`);
  }

  const rand = new Uint8Array(4);
  globalThis.crypto.getRandomValues(rand);
  const seed = params.bufferSeed?.trim() || `aud_sp_${bytesToHex(rand)}`; // <= 32-byte Solana seed limit
  const bufferAddress = deriveAddressWithSeed(payer, seed, pid);
  params.onBufferAllocated?.(bufferAddress);
  const sessionId = ((rand[0] | (rand[1] << 8) | (rand[2] << 16) | (rand[3] << 24)) | 1) >>> 0;
  const setupIxs = params.setupInstructions ?? [];

  params.onProgress?.("Allocating temporary 36 KB proof buffer (rent auto-refunds on completion)…");
  const bufRent = await params.rpc.getMinimumBalanceForRentExemption(36_048);
  const createBufIx = buildCreateAccountWithSeedIx({
    payer,
    newAccount: bufferAddress,
    base: payer,
    seed,
    lamports: bufRent,
    space: 36_048,
    owner: pid,
  });

  // Dynamically size chunks & tail for today's 4,096 B TxV1, Jan 2027 8,192 B (SIMD-0742), or Feb 2027 12,288 B (+ SIMD-0759 ML-DSA-44)!
  const signerScheme = isTypedSigner(params.signer) ? params.signer.scheme : TYPED_SIGNER_SCHEME.ED25519;
  const txVersion: 1 | 2 = params.txVersion ?? (signerScheme === TYPED_SIGNER_SCHEME.ML_DSA_44 ? 2 : 1);
  const maxTxSize = params.maxTxSize ?? SOLANA_TX_V1_MAX_SIZE;
  const uploadPlan = computeProofUploadPlan({
    totalBytes: totalLen,
    kind: params.kind,
    maxTxSize,
    txVersion,
    signerScheme,
    includesCreateBuffer: true,
    hasSetupIxs: setupIxs.length > 0,
  });
  const sendTx = (instructions: SolanaInstruction[], computeUnitLimit: number) =>
    txVersion === 2
      ? params.rpc.sendAndConfirmV2({
          feePayer: params.signer,
          instructions,
          config: { computeUnitLimit, priorityFeeLamports: prio },
          maxWireSize: maxTxSize,
        })
      : params.rpc.sendAndConfirmV1({
          feePayer: params.signer,
          instructions,
          config: { computeUnitLimit, priorityFeeLamports: prio },
          maxWireSize: maxTxSize,
        });

  const maxTail = uploadPlan.tailMax;
  const chunk0Len = Math.min(uploadPlan.chunk0Max, Math.max(0, totalLen - maxTail));
  const signatures: string[] = [];
  let bufferCreated = false;
  let mintedTicket: string | null = null;

  try {
    // 1. Atomic CreateAccountWithSeed + 0x04 InitOrResetBuf
    const ix04 = createInitOrResetBufIx({
      owner: payer,
      buffer: bufferAddress,
      totalLen,
      sessionId,
      chunk0: payload.subarray(0, chunk0Len),
      programId: pid,
    });
    const r0 = await sendTx([createBufIx, ix04], 65_000);
    bufferCreated = true;
    signatures.push(r0.signature);

    // 2. Intermediate 0x05 WriteChunk uploads
    let off = chunk0Len;
    let ci = 1;
    while (totalLen - off > maxTail) {
      const end = Math.min(off + uploadPlan.chunkMax, totalLen - maxTail);
      params.onProgress?.(`Uploading proof chunk ${ci} directly to Solana…`);
      const ix05 = createWriteChunkIx({
        owner: payer,
        buffer: bufferAddress,
        sessionId,
        chunkIdx: ci++,
        offset: off,
        chunk: payload.subarray(off, end),
        programId: pid,
      });
      const rc = await sendTx([ix05], 25_000);
      signatures.push(rc.signature);
      off = end;
    }

    const uploadTxCount = signatures.length;
    const tailOff = off;
    const tailBytes = payload.subarray(off);

    if (params.kind === "exit") {
      params.onProgress?.("Verifying proof & executing atomic Exit (closing buffer & refunding rent)…");
      const settleIx = params.buildSettlementIx({
        payer,
        bufferAddress,
        ticketAddress: "",
        tailOffset: tailBytes.length > 0 ? tailOff : undefined,
        tailBytes: tailBytes.length > 0 ? tailBytes : undefined,
      });
      // Ensure keepBufferOpen bit (0x80) is cleared so buffer closes and returns ~0.093 SOL rent immediately!
      if (settleIx.data.length > 1) settleIx.data[1] &= ~0x80;
      const rExit = await sendTx([...setupIxs, settleIx], params.computeUnitLimit ?? 1_400_000);
      bufferCreated = false; // closed on-chain!
      signatures.push(rExit.signature);
      return { signatures, finalSignature: rExit.signature, slot: rExit.slot, bufferAddress, uploadTxCount };
    }

    // 3. Fused 0x08 VerifyAndMintTicket (closes buffer if no aux KEMs; otherwise 0x09/0x0A closes buffer!)
    const tid = BigInt(Date.now()) * 1000n + BigInt(sessionId & 0x3ff);
    const hasAux = Boolean(params.auxBytes && params.auxBytes.length > 0);
    params.onProgress?.("Verifying SmallWood+GKR proof on Solana (0x08)…");
    const { instruction: ix08, ticketAddress } = createVerifyAndMintTicketIx({
      owner: payer,
      buffer: bufferAddress,
      ticketNonce: tid,
      mode: params.mode,
      keepBufferOpen: false,
      auxLen: hasAux ? params.auxBytes!.length : undefined,
      authExec: payer,
      pubInputs: params.pubInputsBytes,
      tailOffset: tailBytes.length > 0 ? tailOff : undefined,
      tailBytes: tailBytes.length > 0 ? tailBytes : undefined,
      programId: pid,
    });
    params.onTicketMinted?.(ticketAddress);
    const r08 = await sendTx([ix08], 1_400_000);
    mintedTicket = ticketAddress;
    if (!hasAux) bufferCreated = false; // 0x08 already closed buffer & returned rent!
    signatures.push(r08.signature);

    // 4. Final 0x09 Transact or 0x0A ExecViaEscrow (with atomic setup ATAs when they fit!)
    params.onProgress?.("Confirming settlement directly on Solana…");
    const settleIx = params.buildSettlementIx({ payer, bufferAddress, ticketAddress });
    if (params.kind === "transact" && settleIx.data.length > 3) settleIx.data[3] &= ~0x80;
    if (params.kind === "escrow" && settleIx.data.length > 4) settleIx.data[4] &= ~0x80;

    let finalRes: { signature: string; slot: number };
    try {
      finalRes = await sendTx(
        [...setupIxs, settleIx],
        Math.min(1_400_000, (params.computeUnitLimit ?? (params.kind === "escrow" ? 800_000 : 350_000)) + setupIxs.length * 40_000),
      );
    } catch (firstErr) {
      // If oversized when combined with setupIxs, run setupIxs first then settleIx
      if (setupIxs.length > 0 && /4,096|4096|8,192|8192|12,288|12288|exceeds/i.test(String(firstErr))) {
        const rs = await sendTx(setupIxs, Math.min(400_000, 60_000 + setupIxs.length * 40_000));
        signatures.push(rs.signature);
        finalRes = await sendTx([settleIx], params.computeUnitLimit ?? (params.kind === "escrow" ? 800_000 : 350_000));
      } else {
        throw firstErr;
      }
    }
    mintedTicket = null;
    bufferCreated = false;
    signatures.push(finalRes.signature);
    return { signatures, finalSignature: finalRes.signature, slot: finalRes.slot, bufferAddress, uploadTxCount };
  } catch (err) {
    // Reclaim buffer & ticket rent automatically so Direct Self-Pay errors never trap SOL!
    if (bufferCreated) {
      try {
        await sendTx([createCloseProofBufIx(payer, bufferAddress, pid)], 30_000);
      } catch {
        // Best-effort cleanup
      }
    }
    if (mintedTicket) {
      try {
        await sendTx([createCloseTicketIx(payer, mintedTicket, payer, pid)], 30_000);
      } catch {
        // Best-effort cleanup
      }
    }
    throw err;
  }
}
