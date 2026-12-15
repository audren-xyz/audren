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
  createExecViaEscrowIx,
} from "./instructions.js";
import { encodeTxMemo } from "./memos.js";
import {
  associatedTokenAddress,
  bytesEqual,
  bytesToHex,
  deriveAssetIdKb,
  escrowPda,
  hexToBytes,
  vaultAuthPda,
} from "./pda.js";
import { computeNullifierKb, digestToBytes, zeroDigestAt, type DigestKb } from "./poseidon2.js";
import type { WasmInputWitness, WasmJoinSplitRequest, WasmJoinSplitResult } from "./prover-entry.js";
import type { AccountMeta, SolanaInstruction } from "./solana-tx.js";
import type { AudrenWallet, CommitmentTree, IndexedNullifierTree, RecoveredNote } from "./trees.js";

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

  // 2. Smallest single note >= targetAtomic (1 input, minimal note splitting).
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

  // 3. Optimal 2-note pair (exact match first, otherwise smallest surplus).
  let bestPair: [RecoveredNote, RecoveredNote] | null = null;
  let bestSum = 0n;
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
  address?: string;
  label?: string;
  createdAtMs: number;
  updatedAtMs: number;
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
      address: params.address ?? prev?.address,
      label: params.label ?? prev?.label,
      createdAtMs: prev?.createdAtMs ?? now,
      updatedAtMs: now,
    };
    this.entries.set(key, entry);
    return entry;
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
  mode?: number;
  flags2?: number;
  programId?: string;
}

export interface PreparedOneWayEscrowPayout {
  shard: number;
  escrowAddress: string;
  escrowInAta: string;
  destinationTokenOrWallet: string;
  privateChange: bigint;
  feeAmt: bigint;
  flags: number;
  flags2: number;
  header183: Uint8Array;
  ctxHash: Uint8Array;
  routerProgramId: string;
  routerIxData: Uint8Array;
  routerAccounts: AccountMeta[];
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

  if (nativeSolOut) {
    destinationTokenOrWallet = params.destinationAddress;
    routerProgramId = SYSTEM_PROGRAM_ID;
    routerIxData = buildSystemTransferData(params.amount);
    routerAccounts = [
      { pubkey: esc.address, isSigner: false, isWritable: true },
      { pubkey: params.destinationAddress, isSigner: false, isWritable: true },
    ];
  } else {
    destinationTokenOrWallet =
      params.destinationAta ?? associatedTokenAddress(params.destinationAddress, params.mint, tokenProg).address;
    routerProgramId = tokenProg;
    routerIxData = buildSplTransferCheckedData(params.amount, params.decimals);
    routerAccounts = [
      { pubkey: escrowInAta, isSigner: false, isWritable: true },
      { pubkey: params.mint, isSigner: false, isWritable: false },
      { pubkey: destinationTokenOrWallet, isSigner: false, isWritable: true },
      // Note: `escrow` is writable at fixed account #5 of `0x0A ExecViaEscrow`, so Solana runtime marks
      // every occurrence writable (`a.is_writable() == true`) when computing `zero_out_h` on-chain!
      { pubkey: esc.address, isSigner: false, isWritable: true },
    ];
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
    privateChange,
    feeAmt,
    flags,
    flags2,
    header183,
    ctxHash,
    routerProgramId,
    routerIxData,
    routerAccounts,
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
}): PaymentPlan {
  const assetId = deriveAssetIdKb(params.mint);
  const fee = params.feeAtomic ?? 0n;
  const totalNeeded = params.amount + fee;
  const selection = selectSpendableNotes(params.notes, assetId, totalNeeded);
  const paused = params.poolPauseState ?? PAUSE_STATE.OPEN;

  if (!selection.ok) {
    if (selection.needsConsolidation) {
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
    if (paused !== PAUSE_STATE.OPEN) {
      return {
        route: "full_exit",
        visibility: "public_full_exit",
        estimatedTxCount: 9,
        selection,
        kemCount: 0,
        summary:
          "Pool is in soft-pause mode: private transfers are paused, while full exits remain open.",
        privacyNote: "Full exit exposes destination and amount; wait for pool resume for private sends.",
      };
    }
    const repeat = Boolean(params.hasSavedContactChannel);
    return {
      route: repeat ? "transact_repeat_channel" : "transact_first_contact",
      visibility: "fully_shielded",
      estimatedTxCount: 10,
      selection,
      kemCount: repeat ? 0 : 1,
      summary: repeat
        ? "Repeat private transfer over saved contact channel (13 B memo, zero X-Wing capsule — saves ~86% on relay fees)."
        : "First-contact private transfer with 1,120 B post-quantum X-Wing handshake (future transfers to this contact skip the capsule).",
      privacyNote:
        "Recipient, asset, amount, and private change remain hidden on Solana; transaction timing and relay fee payer stay public.",
    };
  }

  // Rule 2: Public payout or everyday recurring purchases.
  const purchases = Math.max(1, params.expectedPurchaseCount ?? 1);
  if (params.intent === "everyday_card" || purchases >= 2) {
    if (params.cardAlreadyFunded) {
      return {
        route: "fund_card_then_tap",
        visibility: "public_card_taps_private_vault",
        estimatedTxCount: purchases,
        selection,
        kemCount: 0,
        summary: `Pay directly from your funded Spending Card (${purchases} × 1 TX, ~$0.001 per tap).`,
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
      summary: `Load your Spending Card once via private escrow (keeping exact private change in your Vault), then pay in 1 TX (~$0.001) per tap.`,
      privacyNote:
        "Card funding and taps are public on Solana; your Vault balance and private change remain hidden.",
      alternativeHint:
        purchases === 1
          ? "For a single one-off public payment, paying directly via one-way escrow uses 2 fewer transactions than loading and closing a Card."
          : undefined,
    };
  }

  // Rule 3: Single public payout -> exact note match uses Full Exit (works even under PAUSE_SOFT!);
  // partial amount uses One-Way Escrow Payout keeping private change in Vault!
  if (selection.exactMatch || paused === PAUSE_STATE.SOFT) {
    return {
      route: "full_exit",
      visibility: "public_full_exit",
      estimatedTxCount: 9,
      selection,
      kemCount: 0,
      summary: selection.exactMatch
        ? "Exact note match: uses atomic Full Exit (supports native SOL unwrap to a 0-SOL wallet, zero private change needed)."
        : "Pool soft-pause active: Full Exit remains available for exact note withdrawals.",
      privacyNote:
        "Destination address and withdrawal amount are public on Solana; sender history stays unlinked.",
    };
  }

  return {
    route: "one_way_escrow_payout",
    visibility: "public_payout_private_change",
    estimatedTxCount: 10,
    selection,
    kemCount: 0,
    summary:
      "Exact-amount public payout via one-way escrow: delivers the exact amount to the destination and keeps your remainder as a fresh private note in your Vault.",
    privacyNote:
      "Public payout amount and recipient are visible on Solana; your remaining Vault balance stays private.",
    alternativeHint:
      "Planning 2+ everyday purchases? Load a Spending Card once to drop each subsequent purchase to 1 TX (~$0.001).",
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
    explanation: "The 150-slot (~60 s) verification ticket window elapsed before settlement landed.",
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
    explanation: "The mint has an unsupported extension (e.g. permanent delegate) or aliased custody accounts.",
    nextAction: "Use a supported classic SPL or allowlisted Token-2022 mint with distinct destination ATAs.",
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
    nextAction: "During soft pause, Full Exits remain open so you can always withdraw existing notes.",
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
    nextAction: "Sync the Card account's live spend bitmap and sign with the next unused index.",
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
  if (/BUFFERS_BUSY|503/i.test(raw)) {
    return {
      name: "GatewayBuffersBusy",
      title: "Gateway proof buffers busy",
      explanation: "All pooled 36 KB proof buffers on this gateway are currently leased.",
      nextAction: "Retry in a few seconds, pick another community gateway, or submit directly without a gateway.",
      retryable: true,
    };
  }
  if (/RATE_LIMITED|429/i.test(raw)) {
    return {
      name: "RateLimited",
      title: "Rate limit reached",
      explanation: "The RPC or gateway temporarily throttled requests.",
      nextAction: "Wait a moment and retry, or point to your own RPC / gateway URL.",
      retryable: true,
    };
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
  return {
    name: "UnknownError",
    title: "Transaction or sync error",
    explanation: raw || "An unexpected error occurred.",
    nextAction: "Review the message, verify your connection and balances, and retry.",
    retryable: true,
  };
}
