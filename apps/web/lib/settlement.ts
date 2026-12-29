import {
  AUDREN_ERROR,
  buildAndSignV1Transaction,
  bytesToHex,
  findLeafCommitmentsOnChain,
  findNullifiersOnChain,
  hexToBytes,
  parseCardState,
  type GatewayRelayCardRequest,
  type GatewayRelayVaultRequest,
  type GmaRpcAccountReader,
  type RichAccountInfo,
  type SolanaInstruction,
  type SolanaRpcClient,
} from "@audren-xyz/sdk";
import { gatewayRelay, type WalletGateway } from "./gateway-fee";
import { explainOperationError } from "./gateway-url";
import { slotsToMinutes } from "./slot-clock";
import { runExclusive } from "./named-lock";

/**
 * Settlement is decided from Solana, never from what a relay says.
 *
 * A gateway can report success without broadcasting, or report failure and land the transaction later.
 * The wallet therefore treats every relay answer as a report and reads the chain through its own RPC.
 *
 * A spent nullifier proves only that the NOTE was spent. Whether THIS payment landed is proven by its
 * own output commitments appearing among the leaves appended since the proof was built. Every proof
 * that leaves the browser is recorded first, with its outputs, so a later read can say which of the
 * wallet's proofs for a note (if any) is the one Solana accepted.
 *
 * The rule that prevents paying twice, in one place:
 * - While a vault proof can still land, no other vault spend goes out, except a repeat of the SAME
 *   payment from the SAME note (the two proofs share a nullifier, so Solana accepts at most one).
 * - While a card tap can still land, no other tap goes out from that card.
 * - While ANY payment to a recipient can still land (vault proof or card tap), no other payment to that
 *   recipient goes out by any route. A tap never blocks payments to unrelated recipients.
 */

// =============================================================================
// Records
// =============================================================================

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

/** Record store for a wallet that has no browser storage: lives exactly as long as the tab's in-memory seed. */
export function createSessionRecordStore(): StorageLike {
  const map = new Map<string, string>();
  return {
    getItem: (k) => (map.has(k) ? (map.get(k) as string) : null),
    setItem: (k, v) => void map.set(k, v),
    removeItem: (k) => void map.delete(k),
  };
}

/** What the user was last told about a proof. Decides how a later outcome is worded. */
type RelayStanding = "pending" | "accepted" | "refused";

/** One proof for a note that left this browser. */
export interface SpendAttempt {
  /** Nullifiers of every note this proof spends, lowercase hex. */
  nullifiersHex: string[];
  /** Output commitments this proof creates (change and recipient), lowercase hex. Empty for a spend with no outputs. */
  outputCommitmentsHex: string[];
  /** Last slot at which the proof is valid. */
  validUntilSlot: string;
  /**
   * True when the proof is bound to a signer only this wallet holds (the Direct Self-Pay temporary
   * signer): nobody else can submit it, so it lands only through a transaction this wallet signs.
   */
  signerBound: boolean;
  /** For a signer-bound proof whose settling transaction was signed: that transaction cannot land after this block height. */
  lastValidBlockHeight?: string;
  /** Short description for messages, e.g. "Private payment of 5 USDC". */
  label: string;
  standing: RelayStanding;
  /** True when the proof went to a gateway, false when the wallet broadcast it. */
  viaGateway: boolean;
  createdAtMs: number;
}

/** Every proof handed out for one note whose outcome Solana has not yet settled. */
export interface InDoubtSpend {
  /** Nullifier of the first input note, lowercase hex. */
  nfHex: string;
  /** Identity of the payment (kind, asset, amount, recipient, memo). Only the same payment may reuse the note. */
  intentKey: string;
  /** Every identifier of the party being paid (owner key, Solana address). Matched across routes. */
  recipientIds: string[];
  /** `MaspPool.nfCount` when the first proof was built: where the nullifier tail read starts. */
  sinceNfCount: number;
  /** `MaspPool.nextSeq` when the first proof was built: where the output-commitment tail read starts. */
  sinceNextSeq: number;
  attempts: SpendAttempt[];
}

interface InDoubtCardTap {
  cardPda: string;
  /** One-time leaf index the tap was signed with. */
  leafIdx: number;
  /** Last slot at which the signed tap is valid. */
  expirySlot: string;
  recipientIds: string[];
  label: string;
  standing: RelayStanding;
  viaGateway: boolean;
  createdAtMs: number;
}

const IN_DOUBT_SPENDS_PREFIX = "audren_in_doubt_spends_v1:";
const IN_DOUBT_TAPS_PREFIX = "audren_in_doubt_taps_v1:";

/** Records are kept per network and per wallet: another wallet's unresolved payments never block this one. */
export function recordScope(cluster: string, walletId: string): string {
  return `${cluster}:${walletId}`;
}

/**
 * Identity of a payment. Two spends with the same key are the same payment from the user's point of
 * view, so a retry of one may reuse its note: whichever proof Solana accepts, the same thing was paid.
 */
export function spendIntentKey(intent: {
  kind: "send" | "merge" | "claim_link" | "claim" | "card_load" | "withdraw" | "swap";
  assetMint: string;
  amountAtomic: bigint;
  recipient: string;
  memo?: string;
}): string {
  return JSON.stringify([intent.kind, intent.assetMint, intent.amountAtomic.toString(), intent.recipient, intent.memo ?? ""]);
}

const spendRecordId = (nfHex: string): string => `spend:${nfHex}`;
const tapRecordId = (cardPda: string, leafIdx: number): string => `tap:${cardPda}:${leafIdx}`;

const HEX64 = /^[0-9a-f]{64}$/;
const isHexList = (v: unknown): v is string[] => Array.isArray(v) && v.every((h) => typeof h === "string" && HEX64.test(h));
const isStanding = (v: unknown): v is RelayStanding => v === "pending" || v === "accepted" || v === "refused";
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isDecimal = (v: unknown): v is string => typeof v === "string" && /^\d{1,20}$/.test(v);
const isIdList = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string" && x.length > 0);

function isAttempt(v: unknown): v is SpendAttempt {
  const a = v as SpendAttempt;
  return Boolean(
    a &&
      typeof a === "object" &&
      isHexList(a.nullifiersHex) &&
      isHexList(a.outputCommitmentsHex) &&
      isDecimal(a.validUntilSlot) &&
      typeof a.signerBound === "boolean" &&
      (a.lastValidBlockHeight === undefined || isDecimal(a.lastValidBlockHeight)) &&
      typeof a.label === "string" &&
      isStanding(a.standing) &&
      typeof a.viaGateway === "boolean" &&
      typeof a.createdAtMs === "number",
  );
}

function isInDoubtSpend(v: unknown): v is InDoubtSpend {
  const r = v as InDoubtSpend;
  return Boolean(
    r &&
      typeof r === "object" &&
      typeof r.nfHex === "string" &&
      HEX64.test(r.nfHex) &&
      typeof r.intentKey === "string" &&
      isIdList(r.recipientIds) &&
      isCount(r.sinceNfCount) &&
      isCount(r.sinceNextSeq) &&
      Array.isArray(r.attempts) &&
      r.attempts.length > 0 &&
      r.attempts.every(isAttempt),
  );
}

function isInDoubtCardTap(v: unknown): v is InDoubtCardTap {
  const r = v as InDoubtCardTap;
  return Boolean(
    r &&
      typeof r === "object" &&
      typeof r.cardPda === "string" &&
      r.cardPda.length >= 32 &&
      isCount(r.leafIdx) &&
      isDecimal(r.expirySlot) &&
      isIdList(r.recipientIds) &&
      typeof r.label === "string" &&
      isStanding(r.standing) &&
      typeof r.viaGateway === "boolean" &&
      typeof r.createdAtMs === "number",
  );
}

function readList<T>(storage: StorageLike, key: string, accept: (v: unknown) => v is T): T[] {
  const raw = storage.getItem(key);
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter(accept) : [];
  } catch {
    return [];
  }
}

/**
 * Writes a list and reports whether the store now holds exactly that list. Callers that are about to
 * hand a proof or tap to anyone must stop when this returns `false`.
 */
function writeList(storage: StorageLike, key: string, list: readonly unknown[]): boolean {
  const raw = JSON.stringify(list);
  try {
    if (list.length === 0) {
      storage.removeItem(key);
      return storage.getItem(key) === null;
    }
    storage.setItem(key, raw);
    return storage.getItem(key) === raw;
  } catch {
    return false;
  }
}

export function loadInDoubtSpends(storage: StorageLike, scope: string): InDoubtSpend[] {
  return readList(storage, `${IN_DOUBT_SPENDS_PREFIX}${scope}`, isInDoubtSpend);
}

export function saveInDoubtSpends(storage: StorageLike, scope: string, list: readonly InDoubtSpend[]): boolean {
  return writeList(storage, `${IN_DOUBT_SPENDS_PREFIX}${scope}`, list);
}

export function loadInDoubtTaps(storage: StorageLike, scope: string): InDoubtCardTap[] {
  return readList(storage, `${IN_DOUBT_TAPS_PREFIX}${scope}`, isInDoubtCardTap);
}

export function saveInDoubtTaps(storage: StorageLike, scope: string, list: readonly InDoubtCardTap[]): boolean {
  return writeList(storage, `${IN_DOUBT_TAPS_PREFIX}${scope}`, list);
}

/** Ids of every unresolved record of a wallet. */
export function liveRecordIds(storage: StorageLike, scope: string): Set<string> {
  return new Set([
    ...loadInDoubtSpends(storage, scope).map((e) => spendRecordId(e.nfHex)),
    ...loadInDoubtTaps(storage, scope).map((t) => tapRecordId(t.cardPda, t.leafIdx)),
  ]);
}

// =============================================================================
// Errors and messages
// =============================================================================

/** Raised when a relay's outcome could not be established; the record stays in place. */
export class OutcomeUnknownError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OutcomeUnknownError";
  }
}

type BlockReason = "may_still_land" | "different_payment" | "same_recipient" | "resolved_earlier" | "evidence_unavailable";

/** Raised by the guards when an unresolved earlier proof or tap forbids sending now. The new payment was not sent. */
export class InDoubtBlockError extends Error {
  readonly reason: BlockReason;
  /** Ids of the records this message is about (`spendRecordId` / `tapRecordId`). Empty for an announcement. */
  readonly refersTo: readonly string[];
  constructor(message: string, reason: BlockReason, refersTo: readonly string[] = []) {
    super(message);
    this.name = "InDoubtBlockError";
    this.reason = reason;
    this.refersTo = refersTo;
  }
}

/** Raised before a proof or tap leaves the browser when the record that prevents a double payment could not be stored. */
export class RecordNotStoredError extends Error {
  constructor() {
    super(
      "The payment was not sent. This browser could not store the record that prevents paying twice (site storage is full or blocked). Free up storage for this site, or export a backup and continue in a browser with working storage.",
    );
    this.name = "RecordNotStoredError";
  }
}

/**
 * Raised when a self-paid payment stopped after part of its proof was published but before its settling
 * transaction was signed. The proof is bound to a signer only this wallet holds and the wallet never
 * signs for it again, so nothing was paid and nothing can be paid from it later.
 */
export class PaymentNotCompletedError extends Error {
  /** `failure` is the sentence for what stopped the payment; `cause` the error that did. */
  constructor(label: string, failure: string, cause?: unknown) {
    super(
      `${label} was not completed. Part of its proof was published on Solana, but only this wallet could finish the payment and it stopped before the final step, so nothing was paid and nothing can be paid from it later. ${failure}`.trim(),
      { cause },
    );
    this.name = "PaymentNotCompletedError";
  }
}

function describeWindow(until: LandingWindow, view: ChainView): string {
  if (until.kind === "block_height") {
    if (view.blockHeight === undefined) return "a minute or two (until its transaction expires)";
    const blocks = until.height > view.blockHeight ? until.height - view.blockHeight : 0n;
    return `about ${slotsToMinutes(blocks)} minute${slotsToMinutes(blocks) === 1 ? "" : "s"} (until its transaction expires)`;
  }
  const slotText = `until Solana slot ${until.slot.toLocaleString("en-US")}`;
  if (view.asOfSlot === undefined) return `a few minutes (${slotText})`;
  const minutes = slotsToMinutes(until.slot > view.asOfSlot ? until.slot - view.asOfSlot : 0n);
  return `about ${minutes} minute${minutes === 1 ? "" : "s"} (${slotText})`;
}

export function describeUnknownOutcome(label: string, reportText: string, until: LandingWindow, view: ChainView): string {
  return (
    `${label}: outcome not known yet. ${reportText ? `${reportText} ` : ""}Solana does not show the payment, ` +
    `but it can still land for ${describeWindow(until, view)}. Do not pay again from other funds until then.`
  );
}

function listLabels(labels: readonly string[]): string {
  return labels.length === 1 ? `An earlier payment (${labels[0]})` : `${labels.length} earlier payments`;
}

function describeMayStillLand(labels: readonly string[], until: LandingWindow, view: ChainView): string {
  return (
    `${listLabels(labels)} may still land on Solana, so the new payment was not sent. ` +
    `You can send again in ${describeWindow(until, view)}, or sooner if Solana shows the earlier payment.`
  );
}

function describeDifferentPayment(label: string, until: LandingWindow, view: ChainView): string {
  return (
    `The new payment was not sent. The funds it would use are tied to an earlier payment (${label}) that may still land. ` +
    `Until then only that same payment can be repeated. Other payments from these funds are possible in ${describeWindow(until, view)}.`
  );
}

function describeSameRecipient(labels: readonly string[], until: LandingWindow, view: ChainView): string {
  return (
    `The new payment was not sent. ${listLabels(labels)} to the same recipient may still land, and sending again could pay them twice. ` +
    `You can pay this recipient again in ${describeWindow(until, view)}, or sooner if Solana shows the earlier payment.`
  );
}

function describeLandedEarlier(labels: readonly string[]): string {
  return `${listLabels(labels)} did land on Solana. Check your balance before paying again.`;
}

/** What the guards say when they stopped a new payment because of news about earlier ones. */
const newPaymentStopped = (announcements: readonly string[]): string => `The new payment was not sent. ${announcements.join(" ")}`;

/** The note is spent, and the read that showed it could not show by which transaction. */
function describeSpentUnsettled(label: string, reportText: string): string {
  return (
    `${label}: outcome not known yet. ${reportText ? `${reportText} ` : ""}Solana shows these funds as spent, ` +
    `and the wallet is checking whether by this payment. Do not pay again until the wallet says which it was.`
  );
}

export function describeEarlierAttemptLanded(earlierLabel: string): string {
  return `An earlier attempt landed instead of this one: ${earlierLabel}. It used the same funds, so this attempt can no longer land and nothing was paid twice.`;
}

function describeSpentElsewhere(label: string): string {
  return `${label} did not land. The funds it would have used were spent by a transaction this browser did not create. Check your balance before paying again.`;
}

const NO_CHANGE_NO_PROOF =
  "A payment that leaves no private change cannot be told apart from another spend of the same funds";

/**
 * The one line shown with a payment that is confirmed only by its note being spent. For a wallet used
 * on one device this is the normal, successful end of a full withdrawal or an exact Card load.
 */
export const SPENT_NOTE_ONLY_CAVEAT = `Solana shows these funds were spent. ${NO_CHANGE_NO_PROOF}, so if this seed is also open on another device, check that the destination received it.`;

/** Said when only the card's counter shows that a tap was accepted. */
export const TAP_COUNTER_ONLY_CAVEAT =
  "Solana shows this Card's counter just past this tap. A tap from another device that uses the same seed would look the same, so if there is one, check that the recipient received the payment.";

/** The same fact for a payment that had been reported as not completed, or whose outcome was not known, until then. */
function describeSpentNoteOnlyAfterDoubt(label: string): string {
  return `${label} was reported as not completed, but Solana shows these funds were spent. ${NO_CHANGE_NO_PROOF}, so check that the destination received it before paying again.`;
}

const STARTED_IN_ANOTHER_TAB_TEXT =
  "The new payment was not sent. Another payment was started from this wallet in another tab and may still land. Wait for it to finish, then try again.";

const EVIDENCE_UNAVAILABLE_TEXT =
  "The new payment was not sent. The wallet could not read from Solana whether an earlier payment landed. Try again shortly. If the pool was re-created or the remembered chain position was reset, a notice at the top of the wallet offers to discard the earlier payment's record.";

// =============================================================================
// Chain evidence
// =============================================================================

/** The chain state one evidence read describes. */
export interface ChainView {
  /** Context slot of the read. Absent when the RPC client cannot report it; nothing is then judged expired. */
  asOfSlot?: bigint;
  /** A block height the chain had reached at or before `asOfSlot`. */
  blockHeight?: bigint;
}

export interface SpendEvidence {
  spent: boolean;
  /**
   * For a spent note: output commitments (lowercase hex) found among the leaves appended since
   * `sinceNextSeq`, or `null` when the source cannot vouch for which outputs exist, or for which of a
   * proof's notes are spent. Ignored while `spent` is false.
   */
  outputsOnChain: ReadonlySet<string> | null;
  /** For a spent note: which of the notes its recorded proofs spend are spent (nullifiers, lowercase hex). */
  spentInputs: ReadonlySet<string>;
}

type LandingWindow = { kind: "slot"; slot: bigint } | { kind: "block_height"; height: bigint };

/**
 * Whether one proof can no longer land, judged only from the chain view of the same read that says
 * "not spent". A proof anyone may submit is dead only after its own `validUntilSlot`. A proof bound to
 * a signer only this wallet holds is also dead once the last
 * transaction the wallet signed for it has passed its last valid block height.
 */
export function attemptCannotLand(attempt: SpendAttempt, view: ChainView): boolean {
  if (view.asOfSlot === undefined) return false;
  if (view.asOfSlot > BigInt(attempt.validUntilSlot)) return true;
  return (
    attempt.signerBound &&
    attempt.lastValidBlockHeight !== undefined &&
    view.blockHeight !== undefined &&
    view.blockHeight > BigInt(attempt.lastValidBlockHeight)
  );
}

function attemptWindow(a: SpendAttempt): LandingWindow {
  return a.signerBound && a.lastValidBlockHeight !== undefined
    ? { kind: "block_height", height: BigInt(a.lastValidBlockHeight) }
    : { kind: "slot", slot: BigInt(a.validUntilSlot) };
}

function windowOrder(w: LandingWindow): bigint {
  // Slot-bound proofs outlive block-height-bound transactions (600+ slots against roughly 150 blocks).
  return w.kind === "slot" ? w.slot + (1n << 62n) : w.height;
}

function latestWindow(windows: readonly LandingWindow[]): LandingWindow {
  return windows.reduce((m, w) => (windowOrder(w) > windowOrder(m) ? w : m));
}

type SpendResolution =
  /** Not spent, and at least one proof can still land. */
  | { state: "alive"; until: LandingWindow }
  /** Not spent, and no proof can land any more. */
  | { state: "expired" }
  /** Spent by the proof at `attemptIndex`: its own outputs are on chain. */
  | { state: "landed"; attemptIndex: number }
  /** Spent, but none of the recorded proofs' outputs are on chain. */
  | { state: "spent_elsewhere" }
  /** Spent, and a recorded proof creates no output, so nothing on chain says which spend of the note this was. */
  | { state: "spent_unattributable" }
  /** Spent, but the outputs could not be read yet. */
  | { state: "spent_unattributed" };

/** True for a proof without outputs when every note it spends is spent: nothing on chain speaks against it. */
const mayHaveSpent = (a: SpendAttempt, spentInputs: ReadonlySet<string>): boolean =>
  a.outputCommitmentsHex.length === 0 && a.nullifiersHex.every((h) => spentInputs.has(h));

/** Decides what happened to one recorded note from the evidence of a single read. */
export function resolveSpend(entry: InDoubtSpend, evidence: SpendEvidence, view: ChainView): SpendResolution {
  if (!evidence.spent) {
    const live = entry.attempts.filter((a) => !attemptCannotLand(a, view));
    return live.length === 0 ? { state: "expired" } : { state: "alive", until: latestWindow(live.map(attemptWindow)) };
  }
  const onChain = evidence.outputsOnChain;
  if (onChain === null) return { state: "spent_unattributed" };
  const index = entry.attempts.findIndex(
    (a) => a.outputCommitmentsHex.length > 0 && a.outputCommitmentsHex.every((h) => onChain.has(h)),
  );
  if (index !== -1) return { state: "landed", attemptIndex: index };
  // A proof without outputs leaves nothing of its own on chain: the nullifier is all there is, and any
  // spend of the note (by this payment or by another device with the same seed) produces the same one. A
  // proof spends all its notes at once, so one that is still unspent rules the proof out.
  return entry.attempts.some((a) => mayHaveSpent(a, evidence.spentInputs)) ? { state: "spent_unattributable" } : { state: "spent_elsewhere" };
}

type SpendGuardVerdict =
  | { kind: "clear" }
  /** A note was settled by a proof the user was not told had succeeded, or by a foreign transaction. */
  | { kind: "resolved_earlier"; message: string }
  /** An earlier proof can still land and the new spend uses other funds: both could settle. */
  | { kind: "may_still_land"; message: string; refersTo: string[] }
  /** The new spend would reuse a tied-up note for a different payment. */
  | { kind: "different_payment"; message: string; refersTo: string[] }
  /** A spent note could not be attributed yet, or the chain could not be read. */
  | { kind: "evidence_unavailable"; message: string; refersTo: string[] };

/**
 * Whether a guard message still describes the records. It stops being true as soon as one of the
 * records it names is resolved or expired, and a "could not read Solana" message stops being true as
 * soon as a later read succeeds. A message that names no record is an announcement and stays.
 */
export function guardMessageIsCurrent(
  shown: { reason: BlockReason; refersTo: readonly string[] },
  live: ReadonlySet<string>,
  evidenceReadSucceeded = false,
): boolean {
  if (shown.reason === "resolved_earlier") return true;
  if (shown.reason === "evidence_unavailable" && evidenceReadSucceeded) return false;
  return shown.refersTo.length > 0 && shown.refersTo.every((id) => live.has(id));
}

interface NewSpend {
  nullifiersHex: readonly string[];
  intentKey: string;
  recipientIds: readonly string[];
}

/**
 * Sorts recorded notes into settled, expired and still-alive, and decides whether a new spend may go
 * out (`spend` is `null` when only reconciling). See the rule at the top of this file.
 */
function judgeInDoubtSpends(params: {
  entries: readonly InDoubtSpend[];
  evidence: readonly SpendEvidence[];
  view: ChainView;
  spend: Pick<NewSpend, "nullifiersHex" | "intentKey"> | null;
  /** Ids of records a payment on this page is settling right now; they are left to it untouched. */
  settling?: ReadonlySet<string>;
}): { keep: InDoubtSpend[]; resolved: InDoubtSpend[]; verdict: SpendGuardVerdict; announcements: string[] } {
  const keep: InDoubtSpend[] = [];
  const resolved: InDoubtSpend[] = [];
  const announcements: string[] = [];
  const alive: Array<{ entry: InDoubtSpend; until: LandingWindow }> = [];
  const unattributed: string[] = [];
  params.entries.forEach((entry, i) => {
    if (params.settling?.has(spendRecordId(entry.nfHex))) {
      keep.push(entry);
      return;
    }
    const res = resolveSpend(entry, params.evidence[i], params.view);
    const last = entry.attempts[entry.attempts.length - 1];
    if (res.state === "alive") {
      keep.push(entry);
      alive.push({ entry, until: res.until });
      return;
    }
    if (res.state === "spent_unattributed") {
      keep.push(entry);
      unattributed.push(spendRecordId(entry.nfHex));
      return;
    }
    resolved.push(entry);
    if (res.state === "landed") {
      const attempt = entry.attempts[res.attemptIndex];
      announcements.push(describeLandedEarlier([attempt.label]));
    } else if (res.state === "spent_elsewhere") {
      announcements.push(describeSpentElsewhere(last.label));
    } else if (res.state === "spent_unattributable") {
      announcements.push(last.standing === "accepted" ? `${last.label}: ${SPENT_NOTE_ONLY_CAVEAT}` : describeSpentNoteOnlyAfterDoubt(last.label));
    }
  });
  const done = (verdict: SpendGuardVerdict) => ({ keep, resolved, announcements, verdict });
  if (announcements.length > 0) return done({ kind: "resolved_earlier", message: newPaymentStopped(announcements) });
  if (unattributed.length > 0) return done({ kind: "evidence_unavailable", message: EVIDENCE_UNAVAILABLE_TEXT, refersTo: unattributed });
  if (params.spend) {
    const spend = params.spend;
    const consumed = new Set(spend.nullifiersHex.map((h) => h.toLowerCase()));
    const reused = alive.find((a) => consumed.has(a.entry.nfHex) && a.entry.intentKey !== spend.intentKey);
    if (reused) {
      const label = reused.entry.attempts[reused.entry.attempts.length - 1].label;
      return done({
        kind: "different_payment",
        message: describeDifferentPayment(label, reused.until, params.view),
        refersTo: [spendRecordId(reused.entry.nfHex)],
      });
    }
    const others = alive.filter((a) => !consumed.has(a.entry.nfHex));
    if (others.length > 0) {
      return done({
        kind: "may_still_land",
        message: describeMayStillLand(
          others.map((a) => a.entry.attempts[a.entry.attempts.length - 1].label),
          latestWindow(others.map((a) => a.until)),
          params.view,
        ),
        refersTo: others.map((a) => spendRecordId(a.entry.nfHex)),
      });
    }
  }
  return done({ kind: "clear" });
}

export type EvidenceRpc = GmaRpcAccountReader & {
  getMultipleAccountsWithContext(
    pubkeys: string[],
    commitment?: "processed" | "confirmed" | "finalized",
    opts?: { minContextSlot?: number },
  ): Promise<{ slot: number; accounts: Array<RichAccountInfo | null> }>;
  getEpochInfo(commitment?: "processed" | "confirmed" | "finalized"): Promise<{ absoluteSlot: number; blockHeight: number }>;
};

/** Raised when the RPC could not give a usable answer about recorded spends; nothing can be decided from it. */
export class EvidenceUnavailableError extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause));
    this.name = "EvidenceUnavailableError";
  }
}

/**
 * Reads, through the wallet's own RPC, what Solana shows for the recorded notes: spent or not as of one
 * context slot, a block height the chain had reached by then (when a self-signed transaction is
 * tracked), and for a spent note the recorded outputs when they show which proof spent it. Any RPC answer that cannot be used
 * (older than the reference point, too long a tail, a transport error) raises `EvidenceUnavailableError`.
 */
export async function readSpendEvidence(
  rpc: EvidenceRpc,
  entries: readonly InDoubtSpend[],
  opts: { programId: string; epoch: number },
): Promise<{ evidence: SpendEvidence[]; view: ChainView }> {
  if (entries.length === 0) return { evidence: [], view: {} };
  try {
    let minContextSlot: number | undefined;
    let blockHeight: bigint | undefined;
    if (entries.some((e) => e.attempts.some((a) => a.lastValidBlockHeight !== undefined))) {
      // One answer carries both numbers, so the height is known to have been reached at that slot.
      const info = await rpc.getEpochInfo("confirmed");
      minContextSlot = info.absoluteSlot;
      blockHeight = BigInt(info.blockHeight);
    }
    const inputs = [...new Set(entries.flatMap((e) => [e.nfHex, ...e.attempts.flatMap((a) => a.nullifiersHex)]))];
    const tail = await findNullifiersOnChain(
      rpc,
      inputs.map((h) => hexToBytes(h)),
      {
        sinceNfCount: entries.reduce((min, e) => Math.min(min, e.sinceNfCount), Number.MAX_SAFE_INTEGER),
        programId: opts.programId,
        epoch: opts.epoch,
        commitment: "confirmed",
        ...(minContextSlot !== undefined ? { minContextSlot } : {}),
      },
    );
    const spentInputs = new Set(inputs.filter((_, i) => tail.spent[i]));
    const evidence: SpendEvidence[] = [];
    for (let i = 0; i < entries.length; i++) {
      if (!spentInputs.has(entries[i].nfHex)) {
        evidence.push({ spent: false, outputsOnChain: null, spentInputs });
        continue;
      }
      const outputs = entries[i].attempts.flatMap((a) => a.outputCommitmentsHex);
      if (outputs.length === 0) {
        // The pool and its pages are separate reads, so the second note of a spend that landed in between can
        // be missing. As for outputs, what is not found proves nothing here: a full ledger decides.
        const mayBeOurs = entries[i].attempts.some((a) => mayHaveSpent(a, spentInputs));
        evidence.push({ spent: true, outputsOnChain: mayBeOurs ? new Set<string>() : null, spentInputs });
        continue;
      }
      const onChain = await findLeafCommitmentsOnChain(
        rpc,
        outputs.map((h) => hexToBytes(h)),
        { sinceNextSeq: entries[i].sinceNextSeq, programId: opts.programId, epoch: opts.epoch, minContextSlot: tail.asOfSlot },
      ).then(
        (res) => new Set(outputs.filter((_, k) => res.found[k]).map((h) => h.toLowerCase())),
        () => null,
      );
      // The nullifier and the leaves come from separate reads, and the leaf read may be answered from a slot
      // just before the one in which the note was spent. Outputs that are found are there; outputs that are
      // not found prove nothing. Only a proof whose outputs are all found is attributed here; "spent by
      // something else" is decided from a full, internally consistent ledger (`applyLedgerSnapshot`).
      const attributed =
        onChain !== null && entries[i].attempts.some((a) => a.outputCommitmentsHex.length > 0 && a.outputCommitmentsHex.every((h) => onChain.has(h)));
      evidence.push({ spent: true, outputsOnChain: attributed ? onChain : null, spentInputs });
    }
    return {
      evidence,
      view: {
        ...(tail.asOfSlot !== undefined ? { asOfSlot: BigInt(tail.asOfSlot) } : {}),
        ...(blockHeight !== undefined && tail.asOfSlot !== undefined ? { blockHeight } : {}),
      },
    };
  } catch (err) {
    throw new EvidenceUnavailableError(err);
  }
}

// =============================================================================
// Shared dependencies and record updates
// =============================================================================

/** What Solana shows for a card account at one context slot. */
export type CardView =
  | { state: "open"; nextTap: number; asOfSlot?: bigint }
  /** The card account is a closed-card tombstone: its tap counter can no longer be read. */
  | { state: "closed"; asOfSlot?: bigint }
  /** No card account was returned. A node that lags, or a card that was never created, looks the same. */
  | { state: "unknown"; asOfSlot?: bigint };

export interface SettlementDeps {
  storage: StorageLike;
  scope: string;
  /** Reads chain evidence for recorded notes; rejects with `EvidenceUnavailableError` when the RPC cannot answer. */
  readEvidence(entries: readonly InDoubtSpend[]): Promise<{ evidence: SpendEvidence[]; view: ChainView }>;
  readCard(cardPda: string): Promise<CardView>;
  /**
   * Runs `fn` while no other tab of this wallet updates the records. Defaults to a Web Lock when the
   * browser has one; without it every update still re-reads the records and removes only what it resolved.
   */
  withLock?<T>(fn: () => T | Promise<T>): Promise<T>;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

function locked<T>(deps: Pick<SettlementDeps, "withLock" | "scope">, fn: () => T | Promise<T>): Promise<T> {
  if (deps.withLock) return deps.withLock(fn);
  return runExclusive(`audren-in-doubt:${deps.scope}`, fn);
}

const sameRecord = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

/**
 * Removes the given spend records, but only where the stored record is still exactly the one that was
 * judged. A record that another tab (or a retry in this tab) changed in the meantime is left alone.
 */
async function removeJudgedSpends(deps: SettlementDeps, judged: readonly InDoubtSpend[]): Promise<boolean> {
  if (judged.length === 0) return false;
  return locked(deps, () => {
    const current = loadInDoubtSpends(deps.storage, deps.scope);
    const next = current.filter((c) => !judged.some((j) => j.nfHex === c.nfHex && sameRecord(j, c)));
    if (next.length === current.length) return false;
    saveInDoubtSpends(deps.storage, deps.scope, next);
    return true;
  });
}

async function removeJudgedTaps(deps: SettlementDeps, judged: readonly InDoubtCardTap[]): Promise<boolean> {
  if (judged.length === 0) return false;
  return locked(deps, () => {
    const current = loadInDoubtTaps(deps.storage, deps.scope);
    const next = current.filter((c) => !judged.some((j) => sameRecord(j, c)));
    if (next.length === current.length) return false;
    saveInDoubtTaps(deps.storage, deps.scope, next);
    return true;
  });
}

/**
 * Records this page is settling right now (`relayAndSettleSpend` / `relayAndSettleTap`), per scope. Those
 * calls report the outcome themselves, so the background check and a ledger sync leave the records alone.
 * A payment that ends without an outcome leaves its record behind, and from then on they report it.
 */
const settlingHere = new Map<string, Set<string>>();

function markSettling(scope: string, id: string): () => void {
  const ids = settlingHere.get(scope) ?? new Set<string>();
  settlingHere.set(scope, ids.add(id));
  return () => void ids.delete(id);
}

const overlaps = (a: readonly string[], b: readonly string[]): boolean => a.some((x) => b.includes(x));

// =============================================================================
// Reconciling records with Solana
// =============================================================================

const ACCEPTED_WINDOW_MS = 45_000;
const REFUSED_WINDOW_MS = 12_000;
const SETTLEMENT_POLL_MS = 2_000;
const SPENT_UNATTRIBUTED_READS = 3;

/**
 * Brings the recorded notes up to date with Solana and returns what to tell the user. Used by the
 * background check while anything is unresolved, and by the guard in front of every new payment. The
 * background check (`background`) says nothing about payments this page is still settling itself.
 */
export async function reconcileInDoubtSpends(
  deps: SettlementDeps,
  spend: Pick<NewSpend, "nullifiersHex" | "intentKey"> | null,
  opts: { background?: boolean } = {},
): Promise<{
  verdict: SpendGuardVerdict;
  announcements: string[];
  remaining: number;
  changed: boolean;
  view: ChainView;
  /** True when a recorded note is spent and only a full ledger sync can say by which transaction. */
  needsFullLedger: boolean;
}> {
  const entries = loadInDoubtSpends(deps.storage, deps.scope);
  if (entries.length === 0) {
    return { verdict: { kind: "clear" }, announcements: [], remaining: 0, changed: false, view: {}, needsFullLedger: false };
  }
  let read: { evidence: SpendEvidence[]; view: ChainView };
  try {
    read = await deps.readEvidence(entries);
  } catch {
    return {
      verdict: { kind: "evidence_unavailable", message: EVIDENCE_UNAVAILABLE_TEXT, refersTo: entries.map((e) => spendRecordId(e.nfHex)) },
      announcements: [],
      remaining: entries.length,
      changed: false,
      view: {},
      needsFullLedger: false,
    };
  }
  const settling = opts.background ? settlingHere.get(deps.scope) : undefined;
  const judged = judgeInDoubtSpends({ entries, evidence: read.evidence, view: read.view, spend, settling });
  const changed = await removeJudgedSpends(deps, judged.resolved);
  return {
    verdict: judged.verdict,
    announcements: judged.announcements,
    remaining: loadInDoubtSpends(deps.storage, deps.scope).length,
    changed,
    view: read.view,
    needsFullLedger: entries.some(
      (e, i) => !settling?.has(spendRecordId(e.nfHex)) && resolveSpend(e, read.evidence[i], read.view).state === "spent_unattributed",
    ),
  };
}

type TapResolution =
  /** The card's counter stands exactly one past this tap: this tap is the last one Solana accepted. */
  | { state: "landed" }
  /** Not consumed (or not readable) and still valid. */
  | { state: "alive" }
  /** The counter still stands at or below this tap, past the tap's expiry slot as of the same read. */
  | { state: "expired" }
  /**
   * The counter moved past this tap, or the card is closed. The program accepts any leaf at or above its
   * counter and then jumps the counter past it, so a later tap (for example from another device with the
   * same seed) hides whether this one landed. It can no longer land; whether it did is not readable.
   */
  | { state: "undetermined"; why: "overtaken" | "closed" | "unreadable" };

export function resolveTap(tap: Pick<InDoubtCardTap, "leafIdx" | "expirySlot">, view: CardView): TapResolution {
  if (view.state === "closed") return { state: "undetermined", why: "closed" };
  if (view.state === "open") {
    if (view.nextTap === tap.leafIdx + 1) return { state: "landed" };
    if (view.nextTap > tap.leafIdx + 1) return { state: "undetermined", why: "overtaken" };
  }
  if (view.asOfSlot === undefined || view.asOfSlot <= BigInt(tap.expirySlot)) return { state: "alive" };
  // Past its expiry the tap can no longer land. That it never did is known only from a counter that was read.
  return view.state === "open" ? { state: "expired" } : { state: "undetermined", why: "unreadable" };
}

function describeUndeterminedTap(label: string, why: "overtaken" | "closed" | "unreadable"): string {
  if (why === "unreadable") {
    return `${label}: it can no longer land, but the wallet could not read this Card's counter from Solana, so it cannot tell whether the payment landed before it expired. Check the Card's history on Solscan before paying again.`;
  }
  return why === "closed"
    ? `${label}: the Card was closed before Solana showed this payment, so the wallet cannot tell whether it landed. Check the Card's history on Solscan.`
    : `${label}: a later payment moved this Card's counter past it (for example from another device with the same seed), so the wallet cannot tell whether it landed. It can no longer land. Check the Card's history on Solscan before paying again.`;
}

/** Reads a card account through the wallet's RPC together with the context slot of that read. */
export async function readCardView(
  rpc: Pick<EvidenceRpc, "getMultipleAccountsWithContext">,
  cardPda: string,
  programId: string,
): Promise<CardView> {
  const read = await rpc.getMultipleAccountsWithContext([cardPda], "confirmed");
  const asOfSlot = BigInt(read.slot);
  const acc = read.accounts[0];
  if (!acc || acc.owner !== programId) return { state: "unknown", asOfSlot };
  try {
    const parsed = parseCardState(acc.data);
    return parsed.tombstone ? { state: "closed", asOfSlot } : { state: "open", nextTap: parsed.nextTap, asOfSlot };
  } catch {
    return { state: "unknown", asOfSlot };
  }
}

/** Judges one card's recorded taps against what Solana shows for that card. Changes nothing. */
function judgeCardTaps(
  taps: readonly InDoubtCardTap[],
  view: CardView,
): { announcements: string[]; alive: InDoubtCardTap[]; resolved: InDoubtCardTap[] } {
  const announcements: string[] = [];
  const alive: InDoubtCardTap[] = [];
  const resolved: InDoubtCardTap[] = [];
  for (const tap of taps) {
    const res = resolveTap(tap, view);
    if (res.state === "alive") {
      alive.push(tap);
      continue;
    }
    resolved.push(tap);
    if (res.state === "landed") {
      announcements.push(describeLandedEarlier([tap.label]));
    } else if (res.state === "undetermined") {
      announcements.push(describeUndeterminedTap(tap.label, res.why));
    }
  }
  return { announcements, alive, resolved };
}

/**
 * Brings every recorded tap up to date with Solana, card by card, and returns what to tell the user.
 * A card that cannot be read leaves its records as they are.
 */
export async function reconcileInDoubtTaps(
  deps: SettlementDeps,
  opts: { background?: boolean } = {},
): Promise<{ announcements: string[]; remaining: number; changed: boolean; asOfSlot?: bigint }> {
  const settling = opts.background ? settlingHere.get(deps.scope) : undefined;
  const taps = loadInDoubtTaps(deps.storage, deps.scope).filter((t) => !settling?.has(tapRecordId(t.cardPda, t.leafIdx)));
  const announcements: string[] = [];
  const resolved: InDoubtCardTap[] = [];
  let asOfSlot: bigint | undefined;
  for (const cardPda of Array.from(new Set(taps.map((t) => t.cardPda)))) {
    let view: CardView;
    try {
      view = await deps.readCard(cardPda);
    } catch {
      continue;
    }
    asOfSlot = view.asOfSlot ?? asOfSlot;
    const judged = judgeCardTaps(
      taps.filter((t) => t.cardPda === cardPda),
      view,
    );
    announcements.push(...judged.announcements);
    resolved.push(...judged.resolved);
  }
  const changed = await removeJudgedTaps(deps, resolved);
  return { announcements, remaining: loadInDoubtTaps(deps.storage, deps.scope).length, changed, ...(asOfSlot !== undefined ? { asOfSlot } : {}) };
}

export const UNRESOLVED_CHECK_MS = 15_000;

interface WatchTimers {
  set(fn: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

/**
 * Keeps asking Solana about a wallet's unresolved payments, vault proofs and Card taps alike, every
 * `UNRESOLVED_CHECK_MS` until none is left. This is what the sentence "the wallet keeps checking" rests
 * on. `onCheck` receives what each check found. Returns a function that stops the watch; nothing is
 * read or scheduled after it is called.
 */
export function watchUnresolvedPayments(
  deps: SettlementDeps,
  onCheck: (found: {
    announcements: string[];
    /** True when a record was resolved, so balances may have changed. */
    changed: boolean;
    /** False when Solana could not be read for the recorded vault payments. */
    evidenceRead: boolean;
    /** Context slots of the reads, for the wallet's slot history. */
    slots: bigint[];
    /** True when a recorded note is spent and only a full ledger sync can say by which transaction. */
    needsFullLedger: boolean;
  }) => void,
  timers: WatchTimers = { set: (fn, ms) => setTimeout(fn, ms), clear: (h) => clearTimeout(h as ReturnType<typeof setTimeout>) },
): () => void {
  if (liveRecordIds(deps.storage, deps.scope).size === 0) return () => {};
  let stopped = false;
  let handle: unknown = null;
  const check = async () => {
    handle = null;
    let remaining = 1;
    try {
      const [spends, taps] = await Promise.all([
        reconcileInDoubtSpends(deps, null, { background: true }),
        reconcileInDoubtTaps(deps, { background: true }),
      ]);
      if (stopped) return;
      remaining = spends.remaining + taps.remaining;
      onCheck({
        announcements: [...spends.announcements, ...taps.announcements],
        changed: spends.changed || taps.changed,
        evidenceRead: spends.verdict.kind !== "evidence_unavailable" || spends.needsFullLedger,
        slots: [spends.view.asOfSlot, taps.asOfSlot].filter((slot): slot is bigint => slot !== undefined),
        needsFullLedger: spends.needsFullLedger,
      });
    } catch {
      // A check that failed (storage or lock trouble) is tried again; the records are still there.
    }
    if (!stopped && remaining > 0) handle = timers.set(() => void check(), UNRESOLVED_CHECK_MS);
  };
  handle = timers.set(() => void check(), UNRESOLVED_CHECK_MS);
  return () => {
    stopped = true;
    if (handle !== null) timers.clear(handle);
  };
}

/** Throws when a recorded payment to one of `recipientIds` can still land. Runs after both record kinds were reconciled. */
function assertRecipientFree(deps: SettlementDeps, recipientIds: readonly string[], view: ChainView, exempt: (id: string) => boolean): void {
  const spends = loadInDoubtSpends(deps.storage, deps.scope).filter(
    (e) => overlaps(e.recipientIds, recipientIds) && !exempt(spendRecordId(e.nfHex)),
  );
  const taps = loadInDoubtTaps(deps.storage, deps.scope).filter(
    (t) => overlaps(t.recipientIds, recipientIds) && !exempt(tapRecordId(t.cardPda, t.leafIdx)),
  );
  if (spends.length === 0 && taps.length === 0) return;
  const windows: LandingWindow[] = [
    ...spends.flatMap((e) => e.attempts.filter((a) => !attemptCannotLand(a, view)).map(attemptWindow)),
    ...taps.map((t): LandingWindow => ({ kind: "slot", slot: BigInt(t.expirySlot) })),
  ];
  throw new InDoubtBlockError(
    describeSameRecipient(
      [...spends.map((e) => e.attempts[e.attempts.length - 1].label), ...taps.map((t) => t.label)],
      windows.length > 0 ? latestWindow(windows) : { kind: "slot", slot: 0n },
      view,
    ),
    "same_recipient",
    [...spends.map((e) => spendRecordId(e.nfHex)), ...taps.map((t) => tapRecordId(t.cardPda, t.leafIdx))],
  );
}

/** Refuses a new vault spend that could pay next to an unresolved earlier payment. Throws `InDoubtBlockError`. */
export async function guardNewSpend(deps: SettlementDeps, spend: NewSpend): Promise<void> {
  const res = await reconcileInDoubtSpends(deps, spend);
  if (res.verdict.kind === "resolved_earlier") throw new InDoubtBlockError(res.verdict.message, "resolved_earlier");
  if (res.verdict.kind !== "clear") throw new InDoubtBlockError(res.verdict.message, res.verdict.kind, res.verdict.refersTo);
  const taps = await reconcileInDoubtTaps(deps);
  if (taps.announcements.length > 0) throw new InDoubtBlockError(newPaymentStopped(taps.announcements), "resolved_earlier");
  const own = new Set(spend.nullifiersHex.map((h) => spendRecordId(h.toLowerCase())));
  // The same payment from the same note is the one repeat that cannot pay twice.
  assertRecipientFree(deps, spend.recipientIds, res.view, (id) => own.has(id));
}

/** Refuses a new tap that could pay next to an unresolved earlier payment. Throws `InDoubtBlockError`. */
export async function guardNewTap(deps: SettlementDeps, tap: { cardPda: string; recipientIds: readonly string[] }): Promise<void> {
  const taps = await reconcileInDoubtTaps(deps);
  if (taps.announcements.length > 0) throw new InDoubtBlockError(newPaymentStopped(taps.announcements), "resolved_earlier");
  const view: ChainView = taps.asOfSlot !== undefined ? { asOfSlot: taps.asOfSlot } : {};
  const sameCard = loadInDoubtTaps(deps.storage, deps.scope).filter((t) => t.cardPda === tap.cardPda);
  if (sameCard.length > 0) {
    throw new InDoubtBlockError(
      describeMayStillLand(
        sameCard.map((t) => t.label),
        { kind: "slot", slot: sameCard.reduce((m, t) => (BigInt(t.expirySlot) > m ? BigInt(t.expirySlot) : m), 0n) },
        view,
      ),
      "may_still_land",
      sameCard.map((t) => tapRecordId(t.cardPda, t.leafIdx)),
    );
  }
  const spends = await reconcileInDoubtSpends(deps, null);
  if (spends.verdict.kind === "resolved_earlier") throw new InDoubtBlockError(spends.verdict.message, "resolved_earlier");
  // A vault payment that could not be read stays recorded, and blocks this tap only when it pays the same recipient.
  assertRecipientFree(deps, tap.recipientIds, spends.view.asOfSlot !== undefined ? spends.view : view, () => false);
}

// =============================================================================
// Vault spends: hand-off and settlement
// =============================================================================

/**
 * What a settled payment's confirmation rests on. Anything stored about the payment records this:
 * - `own_outputs`: the notes this proof creates are on chain;
 * - `own_transaction`: the wallet's RPC confirmed the settling transaction the wallet signed itself;
 * - `spent_note_only`: the note is spent and the proof creates no note, so nothing on chain ties the
 *   spend to this payment rather than to another spend of the same note.
 */
export type SpendConfirmation = "own_outputs" | "own_transaction" | "spent_note_only";

type SpendSettlement =
  /** Solana shows this proof's own outputs, or the wallet's RPC confirmed the settling transaction it signed itself. */
  | { outcome: "landed"; confirmedBy: "own_outputs" | "own_transaction"; reportedSignatures: string[] }
  /** The gateway accepted the proof but Solana does not show the payment yet. */
  | { outcome: "unconfirmed"; reportedSignatures: string[] }
  /** The same payment landed through an earlier proof; this proof can no longer land. */
  | { outcome: "earlier_landed"; earlierLabel: string }
  /**
   * The funds were spent and the proof creates no note of its own. Shown as a completed payment with
   * `caveat`; kept apart from `landed` wherever the payment is recorded.
   */
  | { outcome: "unattributable"; confirmedBy: "spent_note_only"; caveat: string; reportedSignatures: string[] };

/**
 * What a receipt or any other stored record may say about a settled payment: what its confirmation
 * rests on, and a transaction signature only when the wallet computed it for a transaction it signed
 * itself. A signature a gateway reports is never part of it. `null` for a payment that is not settled.
 */
export function storedConfirmation(settled: SpendSettlement): { confirmedBy: SpendConfirmation; txSignature?: string } | null {
  if (settled.outcome === "unattributable") return { confirmedBy: "spent_note_only" };
  if (settled.outcome !== "landed") return null;
  const own = settled.confirmedBy === "own_transaction" ? settled.reportedSignatures[settled.reportedSignatures.length - 1] : undefined;
  return { confirmedBy: settled.confirmedBy, ...(own !== undefined ? { txSignature: own } : {}) };
}

export interface SpendHandOff {
  /**
   * Must be awaited immediately before the first transaction or request that carries proof bytes (the
   * gateway request, or the first proof upload of a self-paid spend). Records the proof; rejects with
   * `RecordNotStoredError` when the record cannot be stored, or `InDoubtBlockError` when another tab
   * recorded a payment in the meantime. The caller must not send after a rejection.
   */
  leaving(): Promise<void>;
  /**
   * For a self-paid spend: must be awaited immediately before the settling transaction is broadcast,
   * with the block height after which that transaction cannot land. A rejection stops the broadcast.
   */
  settling(tx: { lastValidBlockHeight: bigint }): Promise<void>;
}

/**
 * The one path by which a vault spend leaves the wallet.
 *
 * Order: fee gate, guard against unresolved earlier payments, durable record, hand-off, then the
 * outcome read from Solana. `send` reports what the relay said; it never decides the outcome. Whether
 * proof bytes left the browser is tracked by `handOff.leaving()`, not inferred from the kind of error.
 */
export async function relayAndSettleSpend(
  deps: SettlementDeps,
  p: NewSpend & {
    /** Throws when the fee is not acceptable. Runs before anything else. */
    assertFeeAllowed: () => void;
    outputCommitmentsHex: readonly string[];
    sinceNfCount: number;
    sinceNextSeq: number;
    validUntilSlot: bigint;
    label: string;
    viaGateway: boolean;
    /** True when the proof is bound to a signer only this wallet holds (Direct Self-Pay). */
    signerBound: boolean;
    send: (handOff: SpendHandOff) => Promise<{ status: string; signatures: string[] }>;
    describeFailure: (err: unknown) => string;
  },
): Promise<SpendSettlement> {
  const now = deps.now ?? (() => Date.now());
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  p.assertFeeAllowed();
  const nullifiers = p.nullifiersHex.map((h) => h.toLowerCase());
  await guardNewSpend(deps, p);
  // A payment is recorded under one note that all its attempts spend. A repeat may pair the note of an
  // earlier attempt with another one: it joins that attempt's record, and one read settles both.
  const nfHex =
    loadInDoubtSpends(deps.storage, deps.scope).find((e) => e.intentKey === p.intentKey && nullifiers.includes(e.nfHex))?.nfHex ?? nullifiers[0];

  const attempt: SpendAttempt = {
    nullifiersHex: nullifiers,
    outputCommitmentsHex: p.outputCommitmentsHex.map((h) => h.toLowerCase()),
    validUntilSlot: p.validUntilSlot.toString(),
    signerBound: p.signerBound,
    label: p.label,
    standing: "pending",
    viaGateway: p.viaGateway,
    createdAtMs: now(),
  };
  const ownEntry = (): InDoubtSpend => ({
    nfHex,
    intentKey: p.intentKey,
    recipientIds: [...p.recipientIds],
    sinceNfCount: p.sinceNfCount,
    sinceNextSeq: p.sinceNextSeq,
    attempts: [attempt],
  });
  /** The whole record as this call last saw it stored, kept for when another reader removes it. */
  let lastSeen: InDoubtSpend = ownEntry();
  let recorded = false;
  let settlingSigned = false;
  let settled = () => {};
  const isMine = (a: SpendAttempt) => a.createdAtMs === attempt.createdAtMs && sameRecord(a.outputCommitmentsHex, attempt.outputCommitmentsHex);
  const updateMine = (change: Partial<SpendAttempt>): Promise<boolean> =>
    locked(deps, () => {
      Object.assign(attempt, change);
      const list = loadInDoubtSpends(deps.storage, deps.scope);
      const entry = list.find((e) => e.nfHex === nfHex);
      const index = entry ? entry.attempts.findIndex(isMine) : -1;
      if (!entry || index === -1) return false;
      entry.attempts[index] = { ...entry.attempts[index], ...change };
      return saveInDoubtSpends(deps.storage, deps.scope, list);
    });

  /**
   * Leaves the record for the background check when this call ends without an outcome. It is written
   * back if another tab settled and removed it: that tab told its own user, and nobody told this one.
   */
  const leaveForCheck = (standing: SpendAttempt["standing"]): Promise<unknown> =>
    locked(deps, () => {
      attempt.standing = standing;
      const list = loadInDoubtSpends(deps.storage, deps.scope);
      const stored = list.find((e) => e.nfHex === nfHex);
      const from = stored ?? lastSeen;
      const attempts = from.attempts.some(isMine) ? from.attempts.map((a) => (isMine(a) ? { ...a, standing } : a)) : [attempt, ...from.attempts];
      const next = { ...from, attempts };
      saveInDoubtSpends(deps.storage, deps.scope, stored ? list.map((e) => (e === stored ? next : e)) : [...list, next]);
    }).catch(() => undefined);

  const handOff: SpendHandOff = {
    leaving: () =>
      locked(deps, () => {
        if (recorded) return;
        const list = loadInDoubtSpends(deps.storage, deps.scope);
        // The guard lets a payment pass only when nothing it could land next to is recorded, so whatever is
        // there now came from another tab since: any vault payment other than this one from one of its notes,
        // or a Card tap to the same recipient.
        const existing = list.find((e) => e.nfHex === nfHex);
        const foreign = [
          ...list.filter((e) => !nullifiers.includes(e.nfHex) || e.intentKey !== p.intentKey).map((e) => spendRecordId(e.nfHex)),
          ...loadInDoubtTaps(deps.storage, deps.scope)
            .filter((t) => overlaps(t.recipientIds, p.recipientIds))
            .map((t) => tapRecordId(t.cardPda, t.leafIdx)),
        ];
        if (foreign.length > 0) throw new InDoubtBlockError(STARTED_IN_ANOTHER_TAB_TEXT, "may_still_land", foreign);
        const mine: InDoubtSpend = existing
          ? { ...existing, recipientIds: [...new Set([...existing.recipientIds, ...p.recipientIds])], attempts: [...existing.attempts, attempt] }
          : ownEntry();
        const next = existing ? list.map((e) => (e === existing ? mine : e)) : [...list, mine];
        if (!saveInDoubtSpends(deps.storage, deps.scope, next)) throw new RecordNotStoredError();
        lastSeen = mine;
        recorded = true;
        settled = markSettling(deps.scope, spendRecordId(nfHex));
      }),
    settling: async (tx) => {
      if (!recorded) throw new Error("The payment was not recorded before its settling transaction.");
      if (!(await updateMine({ lastValidBlockHeight: tx.lastValidBlockHeight.toString() }))) throw new RecordNotStoredError();
      settlingSigned = true;
    },
  };

  /** Drops this attempt, or every attempt recorded for the note when the note is known to be spent by this one. */
  const removeMine = (wholeNote = false): Promise<unknown> =>
    locked(deps, () => {
      const list = loadInDoubtSpends(deps.storage, deps.scope);
      const next = list
        .map((e) => (e.nfHex === nfHex ? { ...e, attempts: wholeNote ? [] : e.attempts.filter((a) => !isMine(a)) } : e))
        .filter((e) => e.attempts.length > 0);
      saveInDoubtSpends(deps.storage, deps.scope, next);
    }).catch(() => undefined);

  try {
    let report: { accepted: true; signatures: string[] } | { accepted: false; text: string };
    try {
      const res = await p.send(handOff);
      report = { accepted: true, signatures: res.signatures };
    } catch (err) {
      // No proof byte left the browser: there is nothing to settle and nothing was recorded.
      if (!recorded) throw err;
      if (p.signerBound && !settlingSigned) {
        // Only this wallet's signer can submit the proof, and the wallet never signs for it after this point.
        await removeMine();
        const failure =
          err instanceof RecordNotStoredError
            ? "This browser could not store the record of the final step (site storage is full or blocked), so the wallet did not take it."
            : p.describeFailure(err);
        throw new PaymentNotCompletedError(p.label, failure, err);
      }
      report = { accepted: false, text: p.describeFailure(err) };
    }
    if (!recorded) throw new Error("The payment was not handed off, so it was not sent.");
    if (report.accepted && p.signerBound && !p.viaGateway && settlingSigned) {
      // The wallet's own RPC confirmed the settling transaction the wallet signed itself, under a signature
      // computed locally: that is this payment, whether or not it creates a note. The note is spent by it, so
      // every earlier attempt recorded for the same note is settled with it.
      await removeMine(true);
      return { outcome: "landed", confirmedBy: "own_transaction", reportedSignatures: report.signatures };
    }

    const deadline = now() + (report.accepted ? ACCEPTED_WINDOW_MS : REFUSED_WINDOW_MS);
    let lastView: ChainView = {};
    let until: LandingWindow = attemptWindow(attempt);
    /** Consecutive reads that showed the note spent without showing by which proof. */
    let spentUnattributed = 0;
    for (;;) {
      // When another tab already resolved and removed the stored record, the question is still asked of
      // Solana, for the record as it was last seen.
      const stored = loadInDoubtSpends(deps.storage, deps.scope).find((e) => e.nfHex === nfHex && e.attempts.some(isMine));
      if (stored) lastSeen = stored;
      const entry = lastSeen;
      try {
        const read = await deps.readEvidence([entry]);
        lastView = read.view;
        const res = resolveSpend(entry, read.evidence[0], read.view);
        if (res.state === "alive") until = res.until;
        spentUnattributed = res.state === "spent_unattributed" ? spentUnattributed + 1 : 0;
        if (res.state !== "alive" && res.state !== "spent_unattributed") {
          if (stored) await removeJudgedSpends(deps, [stored]);
          if (res.state === "landed") {
            if (isMine(entry.attempts[res.attemptIndex])) {
              return { outcome: "landed", confirmedBy: "own_outputs", reportedSignatures: report.accepted ? report.signatures : [] };
            }
            return { outcome: "earlier_landed", earlierLabel: entry.attempts[res.attemptIndex].label };
          }
          if (res.state === "spent_unattributable") {
            return {
              outcome: "unattributable",
              confirmedBy: "spent_note_only",
              caveat: report.accepted ? SPENT_NOTE_ONLY_CAVEAT : describeSpentNoteOnlyAfterDoubt(p.label),
              reportedSignatures: report.accepted ? report.signatures : [],
            };
          }
          if (res.state === "spent_elsewhere") throw new OutcomeUnknownError(describeSpentElsewhere(p.label));
          throw new OutcomeUnknownError(
            `${p.label} did not land and can no longer land. ${report.accepted ? "" : `${report.text} `}Nothing was paid. You can send it again.`,
          );
        }
      } catch (err) {
        if (err instanceof OutcomeUnknownError) throw err;
        // An unusable RPC answer is "not seen yet", never a verdict.
      }
      // Outputs of a spend show up within a read or two. After that, only a full ledger sync can say whether
      // this proof or something else spent the note; the record stays and that sync settles it.
      if (spentUnattributed >= SPENT_UNATTRIBUTED_READS) break;
      if (now() + SETTLEMENT_POLL_MS > deadline) break;
      await sleep(SETTLEMENT_POLL_MS);
    }
    if (report.accepted) {
      await leaveForCheck("accepted");
      return { outcome: "unconfirmed", reportedSignatures: report.signatures };
    }
    await leaveForCheck("refused");
    throw new OutcomeUnknownError(
      spentUnattributed > 0 ? describeSpentUnsettled(p.label, report.text) : describeUnknownOutcome(p.label, report.text, until, lastView),
    );
  } finally {
    settled();
  }
}

/**
 * The order of events on the self-paid route, where the wallet itself publishes the proof in one or more
 * transactions and then signs the one that settles.
 *
 * - `beforeProofBytes` is awaited before every transaction that carries proof bytes; the hand-off
 *   (`SpendHandOff.leaving`) runs once, before the first of them.
 * - `beforeSettlementSigning` is awaited before the settling transaction is signed. It can be passed once, and
 *   once more after each `settlementFailed`. The recorded block height never goes down, so once it has passed,
 *   nothing this signer signed can settle the spend. Every settling transaction spends the same note, so Solana
 *   accepts at most one of them, also when a failure was reported wrongly.
 */
export function createSelfPayGate(hooks: {
  onProofPublish?: () => Promise<void>;
  onSettlementBroadcast?: (tx: { lastValidBlockHeight: bigint }) => Promise<void> | void;
}): {
  beforeProofBytes(): Promise<void>;
  beforeSettlementSigning(tx: { lastValidBlockHeight: bigint }): Promise<void>;
  /** The settling transaction signed last was refused, so the signer may sign a replacement. */
  settlementFailed(): void;
} {
  let published = false;
  let settlementClaimed = false;
  let lastHeight = 0n;
  const beforeProofBytes = async (): Promise<void> => {
    if (published) return;
    await hooks.onProofPublish?.();
    published = true;
  };
  return {
    beforeProofBytes,
    async beforeSettlementSigning(tx) {
      if (settlementClaimed) throw new Error("This temporary signer has already been asked to sign its settling transaction.");
      settlementClaimed = true;
      if (tx.lastValidBlockHeight > lastHeight) lastHeight = tx.lastValidBlockHeight;
      await beforeProofBytes();
      await hooks.onSettlementBroadcast?.({ lastValidBlockHeight: lastHeight });
    },
    settlementFailed() {
      settlementClaimed = false;
    },
  };
}

/** Whether the program refused a spend only because its nullifier witness no longer fits the live tree. */
const isStaleWitness = (err: unknown): boolean =>
  explainOperationError(err) === explainOperationError(new Error(`Custom(${AUDREN_ERROR.BadImtWitness})`));

/** Slots kept free before the deadline: a retry has to sync, sign and land in them. */
const SETTLE_RETRY_MARGIN_SLOTS = 20n;
const MAX_SETTLE_PRIORITY_FEE = 256_000n;
/** Limits of its own, because the deadline above is checked with a slot that the RPC reports. */
const MAX_SETTLE_TRIES = 8;
const MAX_SETTLE_RETRY_MS = 120_000;

/**
 * Signs and sends the transaction that settles a self-paid spend, and waits for it.
 *
 * The program checks the spend against the live nullifier tree, and any other payment in the same shard changes
 * that tree. Such a refusal (error 7141) spends nothing and leaves the verified proof in place, so the wallet
 * builds the instructions again from a fresh ledger and signs a replacement with a higher priority fee. It stops when
 * the proof is about to expire or after `MAX_SETTLE_TRIES` transactions, and signs none once `MAX_SETTLE_RETRY_MS`
 * are over. Every other failure is the caller's.
 */
export async function settleSelfPaidSpend(p: {
  rpc: Pick<SolanaRpcClient, "getLatestBlockhash" | "sendRawTransaction" | "confirmTransaction" | "getSlot">;
  gate: Pick<ReturnType<typeof createSelfPayGate>, "beforeSettlementSigning" | "settlementFailed">;
  signer: Parameters<typeof buildAndSignV1Transaction>[0]["feePayer"];
  /** The settling instructions; `retry` asks for a witness from a ledger read now. */
  build: (retry: boolean) => Promise<SolanaInstruction[]>;
  config: Parameters<typeof buildAndSignV1Transaction>[0]["config"];
  /** Last slot at which the proof can settle. Without it nothing is retried. */
  validUntilSlot?: bigint;
  onRetry?: () => void;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}): Promise<{ signature: string; slot: number }> {
  const now = p.now ?? (() => Date.now());
  const sleep = p.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const startedAtMs = now();
  let priorityFeeLamports = p.config.priorityFeeLamports ?? 0n;
  let refusal: unknown;
  const giveUp = (tries: number) =>
    new Error(`Solana refused it ${tries} time${tries === 1 ? "" : "s"} because other payments changed the ledger first, so the wallet stopped trying.`, { cause: refusal });
  for (let attempt = 0; ; attempt++) {
    const instructions = await p.build(attempt > 0);
    const latest = await p.rpc.getLatestBlockhash("confirmed");
    // Reading the ledger again can take long, so the time is checked here, right before a replacement is signed.
    if (attempt > 0 && now() - startedAtMs >= MAX_SETTLE_RETRY_MS) throw giveUp(attempt);
    await p.gate.beforeSettlementSigning({ lastValidBlockHeight: BigInt(latest.lastValidBlockHeight) });
    const built = buildAndSignV1Transaction({
      feePayer: p.signer,
      recentBlockhash: latest.blockhash,
      instructions,
      config: { ...p.config, priorityFeeLamports },
    });
    try {
      // The signature is computed here, so the RPC's reply cannot name another transaction.
      const signature = await p.rpc.sendRawTransaction(built.wireBytes, { expectedSignature: built.signature });
      const { slot } = await p.rpc.confirmTransaction(signature, { commitment: "confirmed" });
      return { signature, slot };
    } catch (err) {
      if (p.validUntilSlot === undefined || !isStaleWitness(err)) throw err;
      refusal = err;
      if (attempt + 1 >= MAX_SETTLE_TRIES || now() - startedAtMs >= MAX_SETTLE_RETRY_MS) throw giveUp(attempt + 1);
      await sleep(Math.min(500 * (attempt + 1), 3_000));
      const slot = await p.rpc.getSlot("confirmed").then(BigInt, () => null);
      if (slot === null || slot + SETTLE_RETRY_MARGIN_SLOTS > p.validUntilSlot) throw err;
      p.gate.settlementFailed();
      p.onRetry?.();
      const raised = (priorityFeeLamports || 1_000n) * 2n;
      priorityFeeLamports = raised > MAX_SETTLE_PRIORITY_FEE ? MAX_SETTLE_PRIORITY_FEE : raised;
    }
  }
}

/** Hands a vault proof to a gateway: the record first, then the request. */
export function sendSpendThroughGateway(
  gateway: WalletGateway,
  body: GatewayRelayVaultRequest,
): (handOff: SpendHandOff) => Promise<{ status: string; signatures: string[] }> {
  return async (handOff) => {
    await handOff.leaving();
    return gatewayRelay(gateway).relayVault(body);
  };
}

// =============================================================================
// Swaps that stopped after their escrow opened
// =============================================================================

export const SWAP_OUTCOME_WAIT_MS = 30_000;

/**
 * Asks Solana what became of a swap whose last step was reported as failed. The transaction may have
 * landed all the same (a confirmation that timed out looks like a failure), and the wallet must not call
 * a completed swap incomplete: the user would swap again.
 *
 * The program closes a swap's ticket when the swap settles, which it accepts up to `expirySlot`, or when
 * it is refunded, which it accepts only after. So a ticket that was seen open at `openSlot` and is gone
 * at a later slot not past `expirySlot` was settled. Gone later than that, it may be either. "open" is
 * what the last read showed: when that read failed, an earlier one no longer says how the swap stands.
 */
export async function readSwapOutcome(p: {
  rpc: Pick<EvidenceRpc, "getMultipleAccountsWithContext">;
  ticketAddress: string;
  /** Context slot of a read that showed the ticket open; without one nothing can be concluded. */
  openSlot: number | undefined;
  expirySlot: bigint;
  /** How long to wait for an open ticket to close; 0 reads once. */
  waitMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}): Promise<"settled" | "open" | "unknown"> {
  if (p.openSlot === undefined) return "unknown";
  const now = p.now ?? (() => Date.now());
  const sleep = p.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const deadline = now() + (p.waitMs ?? SWAP_OUTCOME_WAIT_MS);
  for (;;) {
    let last: "open" | "unknown" = "unknown";
    try {
      const read = await p.rpc.getMultipleAccountsWithContext([p.ticketAddress], "confirmed", { minContextSlot: p.openSlot });
      if (read.accounts[0]) last = "open";
      else if (read.slot > p.openSlot) return BigInt(read.slot) <= p.expirySlot ? "settled" : "unknown";
    } catch {
      // An unusable RPC answer says nothing about the swap.
    }
    if (now() + SETTLEMENT_POLL_MS > deadline) return last;
    await sleep(SETTLEMENT_POLL_MS);
  }
}

// =============================================================================
// Spending Card taps
// =============================================================================

interface TapHandOff {
  /**
   * Must be awaited immediately before the signed tap leaves the browser. Records it; rejects with
   * `RecordNotStoredError` when the record cannot be stored. The caller must not send after a rejection.
   */
  leaving(tap: { leafIdx: number; expirySlot: bigint }): Promise<void>;
  /**
   * Withdraws the hand-off when the party the tap was given to has stated that it did not send it and
   * cannot send it later (the user declined the wallet extension's prompt).
   */
  retract(): Promise<void>;
}

type TapSettlement =
  /**
   * `own_transaction`: the wallet's RPC confirmed the transaction the wallet sent itself. `card_counter`:
   * the card's counter stands just past this tap, which a tap signed with the same seed on another
   * device would show as well.
   */
  | { outcome: "landed"; confirmedBy: "own_transaction" | "card_counter"; leafIdx: number; reportedSignatures: string[] }
  | { outcome: "unconfirmed"; leafIdx: number; reportedSignatures: string[] };

/**
 * The one path by which a Spending Card tap leaves the wallet: fee gate, guard, durable record,
 * hand-off, then the outcome read from the card's on-chain counter.
 */
export async function relayAndSettleTap(
  deps: SettlementDeps,
  p: {
    assertFeeAllowed: () => void;
    cardPda: string;
    recipientIds: readonly string[];
    label: string;
    viaGateway: boolean;
    send: (handOff: TapHandOff) => Promise<{ status: string; signatures: string[] }>;
    describeFailure: (err: unknown) => string;
  },
): Promise<TapSettlement> {
  const now = deps.now ?? (() => Date.now());
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  p.assertFeeAllowed();
  await guardNewTap(deps, p);

  const left: { tap: InDoubtCardTap | null } = { tap: null };
  let settled = () => {};
  const isMine = (e: InDoubtCardTap) => left.tap !== null && e.cardPda === left.tap.cardPda && e.leafIdx === left.tap.leafIdx;
  const replaceMine = (next: InDoubtCardTap | null): Promise<boolean> =>
    locked(deps, () => {
      const rest = loadInDoubtTaps(deps.storage, deps.scope).filter((e) => !isMine(e));
      return saveInDoubtTaps(deps.storage, deps.scope, next ? [...rest, next] : rest);
    });
  const handOff: TapHandOff = {
    leaving: (tap) =>
      locked(deps, () => {
        if (left.tap) return;
        const record: InDoubtCardTap = {
          cardPda: p.cardPda,
          leafIdx: tap.leafIdx,
          expirySlot: tap.expirySlot.toString(),
          recipientIds: [...p.recipientIds],
          label: p.label,
          standing: "pending",
          viaGateway: p.viaGateway,
          createdAtMs: now(),
        };
        const list = loadInDoubtTaps(deps.storage, deps.scope);
        // The guard passed, so what is there now came from another tab since: a tap from this Card, or any
        // payment to this recipient.
        const foreign = [
          ...list
            .filter((e) => e.cardPda === p.cardPda || overlaps(e.recipientIds, p.recipientIds))
            .map((e) => tapRecordId(e.cardPda, e.leafIdx)),
          ...loadInDoubtSpends(deps.storage, deps.scope)
            .filter((e) => overlaps(e.recipientIds, p.recipientIds))
            .map((e) => spendRecordId(e.nfHex)),
        ];
        if (foreign.length > 0) throw new InDoubtBlockError(STARTED_IN_ANOTHER_TAB_TEXT, "may_still_land", foreign);
        if (!saveInDoubtTaps(deps.storage, deps.scope, [...list, record])) throw new RecordNotStoredError();
        left.tap = record;
        settled = markSettling(deps.scope, tapRecordId(record.cardPda, record.leafIdx));
      }),
    retract: async () => {
      if (!left.tap) return;
      await replaceMine(null);
      left.tap = null;
    },
  };

  try {
    let report: { accepted: true; signatures: string[] } | { accepted: false; text: string };
    try {
      const res = await p.send(handOff);
      report = { accepted: true, signatures: res.signatures };
    } catch (err) {
      if (!left.tap) throw err;
      report = { accepted: false, text: p.describeFailure(err) };
    }
    const tap = left.tap;
    if (!tap) throw new Error("The Card payment was not handed off, so it was not sent.");

    const deadline = now() + (report.accepted ? ACCEPTED_WINDOW_MS : REFUSED_WINDOW_MS);
    let lastSlot: bigint | undefined;
    for (;;) {
      try {
        const view = await deps.readCard(p.cardPda);
        lastSlot = view.asOfSlot;
        const res = resolveTap(tap, view);
        if (res.state !== "alive") {
          await replaceMine(null);
          if (res.state === "landed") {
            return {
              outcome: "landed",
              confirmedBy: report.accepted && !p.viaGateway ? "own_transaction" : "card_counter",
              leafIdx: tap.leafIdx,
              reportedSignatures: report.accepted ? report.signatures : [],
            };
          }
          if (res.state === "undetermined") throw new OutcomeUnknownError(describeUndeterminedTap(p.label, res.why));
          throw new OutcomeUnknownError(
            `${p.label} did not land and can no longer land. ${report.accepted ? "" : `${report.text} `}Nothing was paid. You can pay again.`,
          );
        }
      } catch (err) {
        if (err instanceof OutcomeUnknownError) throw err;
      }
      if (now() + SETTLEMENT_POLL_MS > deadline) break;
      await sleep(SETTLEMENT_POLL_MS);
    }
    if (report.accepted) {
      // The record stays until the counter is read: until then no other tap may be signed with this index.
      await replaceMine({ ...tap, standing: "accepted" });
      // The wallet's own RPC confirmed the transaction the wallet sent itself, so the tap landed.
      if (!p.viaGateway) return { outcome: "landed", confirmedBy: "own_transaction", leafIdx: tap.leafIdx, reportedSignatures: report.signatures };
      return { outcome: "unconfirmed", leafIdx: tap.leafIdx, reportedSignatures: report.signatures };
    }
    await replaceMine({ ...tap, standing: "refused" });
    throw new OutcomeUnknownError(
      describeUnknownOutcome(p.label, report.text, { kind: "slot", slot: BigInt(tap.expirySlot) }, lastSlot !== undefined ? { asOfSlot: lastSlot } : {}),
    );
  } finally {
    settled();
  }
}

/** Hands a signed tap to a gateway: sign, record, then the request. */
export function sendTapThroughGateway(
  gateway: WalletGateway,
  sign: () => Promise<{ leafIdx: number; expirySlot: bigint; body: GatewayRelayCardRequest }>,
): (handOff: TapHandOff) => Promise<{ status: string; signatures: string[] }> {
  return async (handOff) => {
    const signed = await sign();
    await handOff.leaving({ leafIdx: signed.leafIdx, expirySlot: signed.expirySlot });
    return gatewayRelay(gateway).relayCard(signed.body);
  };
}

// =============================================================================
// Full-ledger pass and records that can no longer be judged
// =============================================================================

/**
 * Brings the records up to date from a full, verified ledger the wallet has just synced. A full ledger
 * is internally consistent (its nullifiers and its leaves belong to one state), so this is where a
 * spent note is attributed for good: to one of the recorded proofs, to none of them, or to nobody when
 * the proof creates no note. It has no context slot, so nothing is judged expired here; for notes still
 * unspent it moves the tail-read starting point forward so later tail reads stay short. The records are
 * read and written inside the lock, as they are now, not as they were when the sync started.
 */
export function applyLedgerSnapshot(
  deps: Pick<SettlementDeps, "storage" | "scope" | "withLock">,
  ledger: {
    nfCount: number;
    hasNullifier(nfHex: string): boolean;
    /** Output commitments (lowercase hex) present among leaves at positions `>= sinceNextSeq`. */
    outputsSince(sinceNextSeq: number, commitmentsHex: readonly string[]): Set<string>;
  },
): Promise<{ announcements: string[]; remaining: number }> {
  return locked(deps, () => {
    const entries = loadInDoubtSpends(deps.storage, deps.scope);
    if (entries.length === 0) return { announcements: [], remaining: 0 };
    const evidence: SpendEvidence[] = entries.map((e) => {
      const spentInputs = new Set([e.nfHex, ...e.attempts.flatMap((a) => a.nullifiersHex)].filter((h) => ledger.hasNullifier(h)));
      return spentInputs.has(e.nfHex)
        ? { spent: true, outputsOnChain: ledger.outputsSince(e.sinceNextSeq, e.attempts.flatMap((a) => a.outputCommitmentsHex)), spentInputs }
        : { spent: false, outputsOnChain: null, spentInputs };
    });
    const judged = judgeInDoubtSpends({ entries, evidence, view: {}, spend: null, settling: settlingHere.get(deps.scope) });
    const keep = judged.keep.map((e) =>
      ledger.hasNullifier(e.nfHex) || ledger.nfCount <= e.sinceNfCount ? e : { ...e, sinceNfCount: ledger.nfCount },
    );
    saveInDoubtSpends(deps.storage, deps.scope, keep);
    return { announcements: judged.announcements, remaining: keep.length };
  });
}

/**
 * Records whose reference point lies beyond what the pool now shows (the pool was re-created, or the
 * remembered chain position was reset to a shorter chain). No read can ever settle them.
 */
export function findUnjudgeableSpends(
  deps: Pick<SettlementDeps, "storage" | "scope">,
  pool: { nfCount: number; nextSeq: number },
): InDoubtSpend[] {
  return loadInDoubtSpends(deps.storage, deps.scope).filter((e) => e.sinceNfCount > pool.nfCount || e.sinceNextSeq > pool.nextSeq);
}

/** Removes records at the user's explicit request. The wallet stops guarding against those payments landing later. */
export function discardInDoubtSpends(deps: Pick<SettlementDeps, "storage" | "scope" | "withLock">, nfHexes: readonly string[]): Promise<void> {
  const drop = new Set(nfHexes);
  return locked(deps, () => {
    saveInDoubtSpends(
      deps.storage,
      deps.scope,
      loadInDoubtSpends(deps.storage, deps.scope).filter((e) => !drop.has(e.nfHex)),
    );
  });
}

/** Hex form of a nullifier or commitment for records. */
export function recordHex(bytes: Uint8Array): string {
  return bytesToHex(bytes).toLowerCase();
}
