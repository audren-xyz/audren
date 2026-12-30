/**
 * Automatic 1-or-2 note selection, the contact-channel book, and plain-language `AudrenError` messages.
 */

import { AUDREN_ERROR } from "./constants.js";
import { bytesToHex, hexToBytes } from "./pda.js";
import type { AssetIdKb } from "./poseidon2.js";
import type { RecoveredNote } from "./trees.js";
import { ContactChannel } from "./xwing.js";
import { digestFromBytes, digestToBytes } from "./poseidon2.js";

// =============================================================================
// 1. Automatic 1-or-2 Note Selection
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
  recommendedMergePair?: [RecoveredNote, RecoveredNote];
}

export type NoteSelectionResult = NoteSelectionSuccess | NoteSelectionFailure;

export function selectSpendableNotes(
  notes: readonly RecoveredNote[],
  assetId: AssetIdKb,
  targetAtomic: bigint,
  opts?: { maxInputs?: 1 | 2 },
): NoteSelectionResult {
  if (targetAtomic <= 0n) throw new RangeError("targetAtomic must be strictly positive");
  const maxInputs = opts?.maxInputs ?? 2;
  const eligible = notes
    .filter((n) => n.amount > 0n && n.assetId[0] === assetId[0] && n.assetId[1] === assetId[1])
    .slice()
    .sort((a, b) => (a.amount < b.amount ? -1 : a.amount > b.amount ? 1 : a.globalPos - b.globalPos));

  let totalBalance = 0n;
  for (const n of eligible) totalBalance += n.amount;

  // 1. Exact single-note match (zero change — fastest `SUITE_1IN_UNION` / `PAUSE_SOFT` exit!).
  for (const n of eligible) {
    if (n.amount === targetAtomic) {
      return { ok: true, selected: [n], totalSelected: n.amount, change: 0n, exactMatch: true };
    }
  }
  if (maxInputs >= 2) {
    // 2. Exact two-note match (zero change).
    for (let i = 0; i < eligible.length; i++) {
      for (let j = i + 1; j < eligible.length; j++) {
        const sum = eligible[i].amount + eligible[j].amount;
        if (sum === targetAtomic) {
          return { ok: true, selected: [eligible[j], eligible[i]], totalSelected: sum, change: 0n, exactMatch: true };
        }
      }
    }
  }
  // 3. Smallest single note > targetAtomic (1 input, single private change output).
  for (const n of eligible) {
    if (n.amount > targetAtomic) {
      return { ok: true, selected: [n], totalSelected: n.amount, change: n.amount - targetAtomic, exactMatch: false };
    }
  }
  if (maxInputs >= 2) {
    // 4. Optimal 2-note pair with smallest surplus > targetAtomic (`SUITE_2IN_UNION` 2-stage resumable).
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
      return { ok: true, selected: bestPair, totalSelected: bestSum, change: bestSum - targetAtomic, exactMatch: false };
    }
  }

  const maxTwoNoteAmount =
    maxInputs === 1
      ? eligible.length >= 1
        ? eligible[eligible.length - 1].amount
        : 0n
      : eligible.length >= 2
        ? eligible[eligible.length - 1].amount + eligible[eligible.length - 2].amount
        : eligible.length === 1
          ? eligible[0].amount
          : 0n;
  const needsConsolidation = totalBalance >= targetAtomic && eligible.length >= (maxInputs === 1 ? 2 : 3);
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
// 2. Persistent Contact-Channel Book (`55 B` Repeat Memos w/ 88-bit `invRef`; Manual Rotation Protects Earlier Payments Only)
// =============================================================================

export interface SavedContactChannel {
  peerOwnerPkHex: string;
  chKeyHex: string;
  rotEpoch: number;
  address?: string;
  label?: string;
  createdAtMs: number;
  updatedAtMs: number;
}

export class ContactChannelBook {
  private readonly entries = new Map<string, SavedContactChannel>();

  constructor(initial: readonly SavedContactChannel[] = []) {
    for (const e of initial) {
      if (/^[0-9a-f]{64}$/i.test(e.peerOwnerPkHex) && /^[0-9a-f]{64}$/i.test(e.chKeyHex)) {
        this.entries.set(e.peerOwnerPkHex.toLowerCase(), {
          ...e,
          peerOwnerPkHex: e.peerOwnerPkHex.toLowerCase(),
          chKeyHex: e.chKeyHex.toLowerCase(),
          rotEpoch: Math.max(0, Math.trunc(e.rotEpoch)),
        });
      }
    }
  }

  get(peerOwnerPkHex: string): SavedContactChannel | undefined {
    return this.entries.get(peerOwnerPkHex.toLowerCase());
  }

  getChannel(peerOwnerPkHex: string): ContactChannel | null {
    const e = this.get(peerOwnerPkHex);
    if (!e) return null;
    const pk = digestFromBytes(hexToBytes(e.peerOwnerPkHex));
    if (!pk) return null;
    return new ContactChannel(pk, hexToBytes(e.chKeyHex), e.rotEpoch);
  }

  saveChannel(channel: ContactChannel, meta?: { address?: string; label?: string; nowMs?: number }): SavedContactChannel {
    const key = bytesToHex(digestToBytes(channel.peerOwnerPk));
    const now = meta?.nowMs ?? Date.now();
    const prev = this.entries.get(key);
    const entry: SavedContactChannel = {
      peerOwnerPkHex: key,
      chKeyHex: bytesToHex(channel.exportChannelKey()),
      rotEpoch: channel.rotEpoch,
      address: meta?.address ?? prev?.address,
      label: meta?.label ?? prev?.label,
      createdAtMs: prev?.createdAtMs ?? now,
      updatedAtMs: now,
    };
    this.entries.set(key, entry);
    return entry;
  }

  list(): SavedContactChannel[] {
    return Array.from(this.entries.values()).sort((a, b) => b.updatedAtMs - a.updatedAtMs);
  }

  toJSON(): SavedContactChannel[] {
    return this.list();
  }

  static fromJSON(raw: unknown): ContactChannelBook {
    return Array.isArray(raw) ? new ContactChannelBook(raw as SavedContactChannel[]) : new ContactChannelBook();
  }
}

// =============================================================================
// 3. Actionable On-Chain AudrenError Translation (`7101..=7151`)
// =============================================================================

const AUDREN_ERROR_CODES: ReadonlySet<number> = new Set(Object.values(AUDREN_ERROR));

/**
 * The first number in `message` that is an Audren error code, or `NaN`. Reads the forms Solana reports a
 * program error in: `custom program error: 0x1bc5`, `Custom(7109)` and `{"Custom":7109}`. Other hex
 * numbers, such as an instruction tag, are skipped.
 */
function findAudrenErrorCode(message: string): number {
  for (const m of message.matchAll(/Custom"?\s*[(:]\s*(\d+)|0x([0-9a-f]+)|error\s+(\d+)/gi)) {
    const code = m[2] !== undefined ? parseInt(m[2], 16) : Number(m[1] ?? m[3]);
    if (AUDREN_ERROR_CODES.has(code)) return code;
  }
  return NaN;
}

export function describeAudrenError(codeOrMessage: number | string): string {
  const code = typeof codeOrMessage === "number" ? codeOrMessage : findAudrenErrorCode(codeOrMessage);

  switch (code) {
    case AUDREN_ERROR.BadInstruction: return "Malformed Audren instruction payload or missing required account.";
    case AUDREN_ERROR.BadOwner: return "Account is not owned by the Audren program (or Spending Card is permanently closed).";
    case AUDREN_ERROR.BadPda: return "Canonical PDA derivation mismatch — refresh wallet state and retry.";
    case AUDREN_ERROR.BadMagic: return "Unexpected on-chain account header magic.";
    case AUDREN_ERROR.EpochFull: return "Current epoch reached 889,192,448 notes — switch to the next epoch.";
    case AUDREN_ERROR.BadHistory: return "Your proof snapshot fell behind the 168-append RootHistory window — retry against CheckpointRing or refresh state.";
    case AUDREN_ERROR.DoubleSpend: return "This private note was already spent.";
    case AUDREN_ERROR.BadNote: return "Note commitment or KoalaBear digest validation failed.";
    case AUDREN_ERROR.BadAmount: return "Amount is zero, below minimum deposit, or does not balance.";
    case AUDREN_ERROR.BadRecipient: return "Invalid recipient account or ATA owner mismatch.";
    case AUDREN_ERROR.InsufficientVault: return "AssetVault balance is below the requested payout.";
    case AUDREN_ERROR.BadProofLen: return "Proof length or ProofBuf size mismatch.";
    case AUDREN_ERROR.BadSuite: return "Unknown SmallWood+GKR proof suite ID.";
    case AUDREN_ERROR.BadTokenAccount: return "Token account mint, owner, or program mismatch.";
    case AUDREN_ERROR.ForbiddenToken2022Ext: return "This Token-2022 mint carries an extension outside Audren's safe 7-extension allowlist (TransferFeeConfig, MetadataPointer, TokenMetadata, GroupPointer, TokenGroup, GroupMemberPointer, TokenGroupMember) and cannot be shielded.";
    case AUDREN_ERROR.UnderCredit: return "Net token amount credited after transfer fee did not match expected credit.";
    case AUDREN_ERROR.OutflowCapExceeded: return "This withdrawal exceeds the asset's VaultGuard cap for one transaction or for the current window.";
    case AUDREN_ERROR.SlippageExceeded: return "DeFi swap output fell below your signed minOut slippage floor — transaction safely reverted.";
    case AUDREN_ERROR.EscrowFirewall: return "Blocked unsafe router account inside DeFi escrow or Spending Card CPI firewall.";
    case AUDREN_ERROR.MemoPageFull: return "Current CompactMemoPage or CiphertextPage is full — initialize the next sequential page and retry.";
    case AUDREN_ERROR.PartialFillDisallowed: return "Router left unspent input tokens while refundLeftover was disabled.";
    case AUDREN_ERROR.ValueOverflow: return "Arithmetic overflow in amount or fee calculation.";
    case AUDREN_ERROR.RelayerMismatch: return "Transaction payer does not match the proof's bound relayer.";
    case AUDREN_ERROR.FreezableMint: return "This mint has an active freeze authority and this vault/card disallowed freezable mints.";
    case AUDREN_ERROR.EpochMismatch: return "Account epoch does not match the instruction epoch.";
    case AUDREN_ERROR.BadLeafPage: return "Sequential LeafPage account missing or mismatched — initialize the next LeafPage and retry.";
    case AUDREN_ERROR.CardReplay: return "Spending Card tap index was already used, expired, or signature failed verification.";
    case AUDREN_ERROR.TicketExpired: return "The time limit does not fit. Usually a proof, Card signature or swap ticket was used after its last slot: make a new one, and get the tokens of an expired swap back with ixSettleDefiEscrow without a route. If exactly that refund was refused, the swap has not expired yet: pass its cancelKey to end it now, or wait for its expirySlot. If opening a swap was refused, its expirySlot has passed or is more than a day ahead.";
    case AUDREN_ERROR.Unauthorized: return "Not authorized: the signer may not do this governance action, or the cancel key is not the one of this swap ticket.";
    case AUDREN_ERROR.PoolPaused: return "Pool is currently paused (under Soft Pause, full public exits with zero private change stay open within the mint's withdrawal cap).";
    case AUDREN_ERROR.TimelockNotReady: return "Governance timelock delay has not elapsed yet.";
    case AUDREN_ERROR.SuiteDisabled: return "Unsupported or disabled proof suite — use zero-conjecture SUITE_1IN_UNION (1) or SUITE_2IN_UNION (3).";
    case AUDREN_ERROR.BadImtWitness: return "Too many other spends landed in this nullifier shard since the witness was made. It allows 31, less those that already waited there. Sync, build a new witness with ledger.imt.buildWitness, and send the same proof again; nothing was spent.";
    case AUDREN_ERROR.BadMemoPage: return "CompactMemoPage or CiphertextPage ID mismatch — refresh PoolConfig active page IDs.";
    case AUDREN_ERROR.CardReclaimTooEarly: return "Spending Card inactivity timeout has not elapsed yet; use instant 576 B cold-seed reclaim (mode=0) instead.";
    case AUDREN_ERROR.TimelockExpired: return "Governance timelock 24-hour execution grace window has expired; re-schedule.";
    case AUDREN_ERROR.VaultTvlCapExceeded: return "This deposit exceeds the asset's configured per-vault TVL safety cap.";
    case AUDREN_ERROR.CheckpointTooSoon: return "Minimum CheckpointRing slot interval has not elapsed since the last checkpoint pin.";
    case AUDREN_ERROR.BadCheckpoint: return "Target forest sequence was not found in CheckpointRing — refresh wallet state and retry.";
    case AUDREN_ERROR.MissingDepositAttester: return "This asset vault requires its configured deposit attester signature.";
    case AUDREN_ERROR.ProofStateMismatch: return "Resumable ProofState PDA expired, mismatched, or does not match the proof buffer.";
    case AUDREN_ERROR.DirectoryEntryFinal: return "This Solana address already has other receiving keys, or switched them off for good. Its keys cannot be changed: use another Solana address, or give senders your long address (audpq1…).";
    case AUDREN_ERROR.NullifierQueueFull: return "32 spent notes of this nullifier shard are waiting to be written into its tree. Send the instructions of buildFoldInstructions first, then send the same proof again; nothing was spent.";
    default: return typeof codeOrMessage === "string" ? codeOrMessage : `Audren program error ${code}`;
  }
}
