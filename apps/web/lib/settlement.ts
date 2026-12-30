import {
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
import { gatewayLedgerMoved, isLedgerMovedOn } from "./gateway-url";
import { slotsToMinutes } from "./slot-clock";
import type { FollowUp } from "./follow-ups";
import { runExclusive } from "./named-lock";
import { MAX_NAMED, type PaymentTerms, type Payout } from "./payment-transaction";
import { hasUnseenDamage, readStoredList, writeStoredList, type ListStore } from "./stored-list";

/**
 * Settlement is decided from Solana, never from what a relay says.
 *
 * A gateway can report success without broadcasting, or report failure and land the transaction later.
 * The wallet therefore treats every relay answer as a report and reads the chain through its own RPC.
 *
 * A spent nullifier proves only that the NOTE was spent. Whether THIS payment landed is proven by its
 * own output commitments appearing among the leaves appended since the proof was built, or, for a payment
 * that creates no note, by its transaction as read from Solana. Every proof that leaves the browser is
 * recorded first, with its outputs, so a later read can say which of the wallet's proofs for a note (if
 * any) is the one Solana accepted.
 *
 * The rule that prevents paying twice, in one place:
 * - While a vault proof can still land, no other vault spend goes out, except a repeat of the SAME
 *   payment from the SAME note (the two proofs share a nullifier, so Solana accepts at most one).
 * - While a card tap can still land, no other tap goes out from that card.
 * - While ANY payment to a recipient can still land (vault proof or card tap), no other payment to that
 *   recipient goes out by any route. A tap never blocks payments to unrelated recipients.
 * - A record ends in exactly one of four states: landed, expired, failed, unknown. Its outcome is stored in the same
 *   step that removes the record, and stays until the user has read it. While one that could make the user pay
 *   twice is unread, no new payment goes out.
 * - A note that a payment of this browser spent is remembered for as long as another tab can hold a proof that spends
 *   it too. Such a proof does not go out.
 */

// =============================================================================
// Records
// =============================================================================

/** Record store for a wallet that has no browser storage: lives exactly as long as the tab's in-memory seed. */
export function createSessionRecordStore(): ListStore {
  const map = new Map<string, string>();
  return {
    getItem: (k) => (map.has(k) ? (map.get(k) as string) : null),
    setItem: (k, v) => void map.set(k, v),
    removeItem: (k) => void map.delete(k),
  };
}

/**
 * What is known about a payment besides what Solana shows. `confirmed`: the wallet's own RPC confirmed the transaction
 * the wallet sent itself, and the user was told.
 */
type RelayStanding = "pending" | "accepted" | "refused" | "confirmed";

/** One proof for a note that left this browser. */
export interface SpendAttempt {
  /** Nullifiers of every note this proof spends, lowercase hex. */
  nullifiersHex: string[];
  /** Output commitments this proof creates (change and recipient), lowercase hex. Empty for a spend with no outputs. */
  outputCommitmentsHex: string[];
  /** What it pays out of the pool. */
  pays?: Payout;
  /**
   * Transactions that may have settled it, oldest first: named by the gateway, or signed by this wallet for a
   * signer-bound proof. They say where to look, not what happened.
   */
  signatures?: string[];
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
  /** For a refused hand-off: what the wallet was told. */
  reason?: string;
  /** What has to be done once it is known whether this proof landed. */
  followUps?: FollowUp[];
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
  /** See `ROOM`. */
  room?: string;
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
  reason?: string;
  /** See `ROOM`. */
  room?: string;
}

/**
 * Stored with every record and given up with it. What is learned about the payment, and how it ended, then fits into
 * the place of the record however full the storage is by that time.
 */
const ROOM = " ".repeat(1_000);

/**
 * How a payment that left this browser ended. It is stored until the user has read `news` and everything in `todo` is
 * done, by whichever tab gets to it.
 */
export interface PaymentOutcome {
  /** The id of the record it ends (`spendRecordId`, `tapRecordId`), or of a swap (`swapRecordId`). */
  id: string;
  state: "landed" | "expired" | "failed" | "unknown";
  /** What to tell the user. While `stopsNext` is set and this is unread, no new payment goes out. */
  news?: { text: string; stopsNext: boolean };
  /** The follow-ups of each of its proofs; `landed` is null when Solana cannot show whether that proof landed. */
  todo: FollowUpTask[];
  /** What a stored record of the payment may say about its confirmation. */
  confirmation?: StoredConfirmation;
  /** `createdAtMs` of the attempt that landed, so that the page that made it knows it for its own. */
  landedAttemptMs?: number;
  /** Nullifiers of the notes it spent, kept for `PROOF_LIFE_MS`. */
  spentHex?: string[];
  atMs: number;
}

export interface FollowUpTask {
  followUp: FollowUp;
  landed: boolean | null;
}

/** Past this, a proof made before has expired, wherever it went. */
export const PROOF_LIFE_MS = 30 * 60_000;

const IN_DOUBT_SPENDS_PREFIX = "audren_in_doubt_spends_v2:";
const IN_DOUBT_TAPS_PREFIX = "audren_in_doubt_taps_v2:";
const OUTCOMES_PREFIX = "audren_payment_outcomes_v2:";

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

export const spendRecordId = (nfHex: string): string => `spend:${nfHex}`;
export const swapRecordId = (ticketAddress: string): string => `swap:${ticketAddress}`;
const tapRecordId = (cardPda: string, leafIdx: number): string => `tap:${cardPda}:${leafIdx}`;

const HEX64 = /^[0-9a-f]{64}$/;
const isHexList = (v: unknown): v is string[] => Array.isArray(v) && v.every((h) => typeof h === "string" && HEX64.test(h));
const isStanding = (v: unknown): v is RelayStanding => v === "pending" || v === "accepted" || v === "refused" || v === "confirmed";
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isDecimal = (v: unknown): v is string => typeof v === "string" && /^\d{1,20}$/.test(v);
const isRoom = (v: unknown): v is string | undefined => v === undefined || typeof v === "string";
const isIdList = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string" && x.length > 0);

function isAttempt(v: unknown): v is SpendAttempt {
  const a = v as SpendAttempt;
  return Boolean(
    a &&
      typeof a === "object" &&
      isHexList(a.nullifiersHex) &&
      isHexList(a.outputCommitmentsHex) &&
      (a.pays === undefined || (typeof a.pays?.to === "string" && isDecimal(a.pays.amount))) &&
      (a.signatures === undefined || isIdList(a.signatures)) &&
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
      r.attempts.every(isAttempt) &&
      isRoom(r.room),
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
      typeof r.createdAtMs === "number" &&
      isRoom(r.room),
  );
}

function isOutcome(v: unknown): v is PaymentOutcome {
  const o = v as PaymentOutcome;
  return Boolean(
    o &&
      typeof o === "object" &&
      typeof o.id === "string" &&
      ["landed", "expired", "failed", "unknown"].includes(o.state) &&
      (o.news === undefined || (typeof o.news?.text === "string" && typeof o.news.stopsNext === "boolean")) &&
      Array.isArray(o.todo) &&
      (o.spentHex === undefined || isHexList(o.spentHex)) &&
      typeof o.atMs === "number",
  );
}

/** The lists that keep a payment from being made twice, for one wallet on one network. */
export const recordLists = (scope: string) =>
  [
    { key: `${IN_DOUBT_SPENDS_PREFIX}${scope}`, accept: isInDoubtSpend },
    { key: `${IN_DOUBT_TAPS_PREFIX}${scope}`, accept: isInDoubtCardTap },
    { key: `${OUTCOMES_PREFIX}${scope}`, accept: isOutcome },
  ] as const;

export function loadInDoubtSpends(storage: ListStore, scope: string): InDoubtSpend[] {
  return readStoredList(storage, `${IN_DOUBT_SPENDS_PREFIX}${scope}`, isInDoubtSpend).items;
}

export function saveInDoubtSpends(storage: ListStore, scope: string, list: readonly InDoubtSpend[]): boolean {
  return writeStoredList(storage, `${IN_DOUBT_SPENDS_PREFIX}${scope}`, isInDoubtSpend, list);
}

export function loadInDoubtTaps(storage: ListStore, scope: string): InDoubtCardTap[] {
  return readStoredList(storage, `${IN_DOUBT_TAPS_PREFIX}${scope}`, isInDoubtCardTap).items;
}

export function saveInDoubtTaps(storage: ListStore, scope: string, list: readonly InDoubtCardTap[]): boolean {
  return writeStoredList(storage, `${IN_DOUBT_TAPS_PREFIX}${scope}`, isInDoubtCardTap, list);
}

export function loadOutcomes(storage: ListStore, scope: string): PaymentOutcome[] {
  return readStoredList(storage, `${OUTCOMES_PREFIX}${scope}`, isOutcome).items;
}

/** Stores outcomes. One that was read and whose follow-ups are done is kept only while another tab may hold a proof for its notes. */
function saveOutcomes(storage: ListStore, scope: string, list: readonly PaymentOutcome[]): boolean {
  const kept = list.filter((o) => o.news || o.todo.length > 0 || (o.spentHex && Date.now() - o.atMs < PROOF_LIFE_MS));
  return writeStoredList(storage, `${OUTCOMES_PREFIX}${scope}`, isOutcome, kept);
}

/** Adds outcomes. A newer one for the same id replaces what the user is told, never what is still to be done. */
function addOutcomes(storage: ListStore, scope: string, added: readonly PaymentOutcome[]): boolean {
  const byId = new Map(loadOutcomes(storage, scope).map((o) => [o.id, o]));
  for (const o of added) {
    const todo = byId.get(o.id)?.todo ?? [];
    byId.set(o.id, { ...o, todo: [...todo, ...o.todo.filter((t) => !todo.some((known) => sameRecord(known, t)))] });
  }
  return saveOutcomes(storage, scope, [...byId.values()]);
}

/** Nullifiers of the notes that payments of this browser spent in the last `PROOF_LIFE_MS`. */
export const recentlySpent = (storage: ListStore, scope: string, nowMs: number): Set<string> =>
  new Set(loadOutcomes(storage, scope).flatMap((o) => (nowMs - o.atMs < PROOF_LIFE_MS && o.spentHex) || []));

/** Ids of every unresolved record of a wallet. */
export function liveRecordIds(storage: ListStore, scope: string): Set<string> {
  return new Set([
    ...loadInDoubtSpends(storage, scope).map((e) => spendRecordId(e.nfHex)),
    ...loadInDoubtTaps(storage, scope).map((t) => tapRecordId(t.cardPda, t.leafIdx)),
  ]);
}

// =============================================================================
// Errors and messages
// =============================================================================

type BlockReason = "may_still_land" | "different_payment" | "same_recipient" | "unread_news" | "evidence_unavailable" | "funds_used" | "card_unread";

/** Raised by the guards when an unresolved earlier proof or tap forbids sending now. The new payment was not sent. */
export class InDoubtBlockError extends Error {
  readonly reason: BlockReason;
  /** Ids of the records, or of the unread news, this message is about. */
  readonly refersTo: readonly string[];
  constructor(message: string, reason: BlockReason, refersTo: readonly string[]) {
    super(message);
    this.name = "InDoubtBlockError";
    this.reason = reason;
    this.refersTo = refersTo;
  }
}

/**
 * Raised when something could not be stored: by default, before a proof or tap leaves the browser, the record that
 * prevents a double payment. `what` says what it means for the user.
 */
export class RecordNotStoredError extends Error {
  constructor(what = "The payment was not sent. This browser could not store the record that prevents paying twice") {
    super(`${what} (site storage is full or blocked). Free up storage for this site, or export a backup and continue in a browser with working storage.`);
    this.name = "RecordNotStoredError";
  }
}

/**
 * Raised when a self-paid payment stopped after part of its proof was published but before its settling
 * transaction was signed. The proof is bound to a signer only this wallet holds and the wallet never
 * signs for it again, so nothing was paid and nothing can be paid from it later.
 */
export class PaymentNotCompletedError extends Error {
  /** `failure` is what stopped the payment; `cause` the error that did. */
  constructor(label: string, failure: string, cause?: unknown) {
    super(`${label} was not made. It stopped before its last step, so nothing was paid and nothing can be paid from it later. What stopped it: ${failure}`, { cause });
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

export function describeEarlierAttemptLanded(earlierLabel: string): string {
  return `An earlier attempt landed instead of this one: ${earlierLabel}. It used the same funds, so this attempt can no longer land and nothing was paid twice.`;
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

const STARTED_IN_ANOTHER_TAB_TEXT =
  "The new payment was not sent. Another payment was started from this wallet in another tab and may still land. Wait for it to finish, then try again.";

const FUNDS_USED_TEXT =
  "The new payment was not sent, because this wallet has just used the same funds for another one. Check your balance, then send again if you still want to.";

export const NOTICE_NOT_STORED = "The notice stays. This browser could not store that you have read it";

const UNREAD_NEWS_TEXT =
  "The new payment was not sent, because there is news about an earlier one. Read the notice at the top of the wallet and dismiss it. Then send again if you still want to.";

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
  /** The proof without outputs that spent the note, and its transaction (see `withTransactions`). */
  paidBy?: { attemptIndex: number; txSignature: string };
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
  /** Spent by the proof at `attemptIndex`: its own outputs are on chain, or Solana shows its transaction. */
  | { state: "landed"; attemptIndex: number; txSignature?: string }
  /** Spent, but none of the recorded proofs' outputs are on chain. */
  | { state: "spent_elsewhere" }
  /** Spent, and the proof at `attemptIndex` creates no output, so nothing on chain says whether it was this one. */
  | { state: "spent_unattributable"; attemptIndex: number }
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
  if (evidence.paidBy) return { state: "landed", ...evidence.paidBy };
  const onChain = evidence.outputsOnChain;
  if (onChain === null) return { state: "spent_unattributed" };
  const index = entry.attempts.findIndex(
    (a) => a.outputCommitmentsHex.length > 0 && a.outputCommitmentsHex.every((h) => onChain.has(h)),
  );
  if (index !== -1) return { state: "landed", attemptIndex: index };
  // A proof without outputs leaves nothing of its own on chain: the nullifier is all there is, and any
  // spend of the note (by this payment or by another device with the same seed) produces the same one. A
  // proof spends all its notes at once, so one that is still unspent rules the proof out.
  const silent = entry.attempts.findIndex((a) => mayHaveSpent(a, evidence.spentInputs));
  return silent !== -1 ? { state: "spent_unattributable", attemptIndex: silent } : { state: "spent_elsewhere" };
}

type SpendGuardVerdict =
  | { kind: "clear" }
  /** An earlier proof can still land and the new spend uses other funds: both could settle. */
  | { kind: "may_still_land"; message: string; refersTo: string[] }
  /** The new spend would reuse a tied-up note for a different payment. */
  | { kind: "different_payment"; message: string; refersTo: string[] }
  /** A spent note could not be attributed yet, or the chain could not be read. */
  | { kind: "evidence_unavailable"; message: string; refersTo: string[] };

/**
 * Whether a guard message still describes the records. It stops being true as soon as one of the records it names is
 * resolved, or the news it points to was read, and a "could not read Solana" message as soon as a later read succeeds.
 */
export function guardMessageIsCurrent(
  shown: { reason: BlockReason; refersTo: readonly string[] },
  live: ReadonlySet<string>,
  unread: ReadonlySet<string>,
  evidenceReadSucceeded = false,
): boolean {
  if (shown.reason === "evidence_unavailable" && evidenceReadSucceeded) return false;
  return shown.refersTo.every((id) => (shown.reason === "unread_news" ? unread : live).has(id));
}

type DecidedSpend = Exclude<SpendResolution, { state: "alive" } | { state: "spent_unattributed" }>;

const reportedText = (reason: string | undefined): string => (reason ? ` What was reported when it was sent: ${reason}` : "");
const sendAgainText = (reason: string | undefined): string =>
  `Nothing was paid and the funds have not moved, so you can try again.${reportedText(reason)}`;

const tasksOf = (attempts: readonly SpendAttempt[], landed: (a: SpendAttempt) => boolean | null): FollowUpTask[] =>
  attempts.flatMap((a) => (a.followUps ?? []).map((followUp) => ({ followUp, landed: landed(a) })));

const confirmationOf = ({ txSignature }: { txSignature?: string }): StoredConfirmation =>
  txSignature ? { confirmedBy: "own_transaction", txSignature } : { confirmedBy: "own_outputs" };

/** What is stored, told and done once it is known how a recorded spend ended. */
function outcomeOfSpend(entry: InDoubtSpend, res: DecidedSpend, atMs: number): PaymentOutcome {
  const last = entry.attempts[entry.attempts.length - 1];
  const spender = "attemptIndex" in res ? entry.attempts[res.attemptIndex] : undefined;
  const winner = res.state === "landed" ? spender : undefined;
  const label = (winner ?? last).label;
  // Combining notes, loading a Card or claiming a link pays nobody else, so doing it again cannot pay anyone twice.
  const paysSomeone = entry.recipientIds.length > 0;
  // The record of a swap says how it goes on once its escrow was opened.
  const goesOn = entry.attempts.some((a) => a.followUps?.some((f) => f.kind === "swap"));
  const told = {
    landed: { state: "landed", news: { text: `${label} went through: Solana shows it.${paysSomeone ? " Do not send it again." : ""}`, stopsNext: true } },
    expired: { state: "expired", news: { text: `${label} did not go through and can no longer land. ${sendAgainText(last.reason)}`, stopsNext: false } },
    spent_elsewhere: {
      state: "failed",
      news: {
        text: `${label} did not go through. Its funds were spent by a transaction this wallet has no record of, for example from another device with the same seed. Check your balance before you pay again.`,
        stopsNext: true,
      },
    },
    spent_unattributable: {
      state: "unknown",
      news: {
        text:
          last.standing === "refused"
            ? `${label} was reported as not completed, but Solana shows that its funds were spent, by it or by another payment. Check whether the destination received it before you pay again.${reportedText(last.reason)}`
            : `${label}: ${SPENT_NOTE_ONLY_CAVEAT}`,
        stopsNext: true,
      },
    },
  } as const;
  const { state, news } = told[res.state];
  return {
    id: spendRecordId(entry.nfHex),
    state,
    ...(goesOn && (state === "landed" || state === "unknown") ? {} : { news }),
    todo: tasksOf(entry.attempts, (a) => (state === "unknown" ? null : a === winner)),
    ...(res.state === "landed" ? { confirmation: confirmationOf(res) } : {}),
    ...(winner ? { landedAttemptMs: winner.createdAtMs } : {}),
    ...(spender ? { spentHex: spender.nullifiersHex } : {}),
    atMs,
  };
}

interface NewSpend {
  nullifiersHex: readonly string[];
  intentKey: string;
  recipientIds: readonly string[];
}

/** A record and how it ended. */
interface Ended<T> {
  record: T;
  outcome: PaymentOutcome;
}

/**
 * Sorts recorded notes into ended and still open, and decides whether a new spend may go out (`spend` is `null` when
 * only reconciling). See the rule at the top of this file.
 */
function judgeInDoubtSpends(params: {
  entries: readonly InDoubtSpend[];
  evidence: readonly SpendEvidence[];
  view: ChainView;
  spend: Pick<NewSpend, "nullifiersHex" | "intentKey"> | null;
  atMs: number;
  /** Ids of records a payment on this page is settling right now; they are left to it untouched. */
  settling?: ReadonlySet<string>;
}): { ended: Ended<InDoubtSpend>[]; verdict: SpendGuardVerdict; needsFullLedger: boolean } {
  const ended: Ended<InDoubtSpend>[] = [];
  const alive: Array<{ entry: InDoubtSpend; until: LandingWindow }> = [];
  const unattributed: string[] = [];
  params.entries.forEach((entry, i) => {
    if (params.settling?.has(spendRecordId(entry.nfHex))) return;
    const res = resolveSpend(entry, params.evidence[i], params.view);
    if (res.state === "alive") alive.push({ entry, until: res.until });
    else if (res.state === "spent_unattributed") unattributed.push(spendRecordId(entry.nfHex));
    else ended.push({ record: entry, outcome: outcomeOfSpend(entry, res, params.atMs) });
  });
  const done = (verdict: SpendGuardVerdict) => ({ ended, verdict, needsFullLedger: unattributed.length > 0 });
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
  storage: ListStore;
  scope: string;
  /** Reads chain evidence for recorded notes; rejects with `EvidenceUnavailableError` when the RPC cannot answer. */
  readEvidence(entries: readonly InDoubtSpend[]): Promise<{ evidence: SpendEvidence[]; view: ChainView }>;
  readCard(cardPda: string): Promise<CardView>;
  /** The transaction among `signatures` that made this payment, as read from Solana (`findPaymentTransaction`). */
  findTransaction(signatures: readonly string[], terms: PaymentTerms): Promise<string | null>;
  /**
   * Runs `fn` while no other tab of this wallet updates the records. Defaults to a Web Lock when the
   * browser has one; without it every update still re-reads the records and removes only what it resolved.
   */
  withLock?<T>(fn: () => T | Promise<T>): Promise<T>;
  /** Called after the records may have changed. */
  onChange?(): void;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

type RecordDeps = Pick<SettlementDeps, "storage" | "scope" | "withLock" | "onChange">;

/** Every update of the records runs here: alone, and followed by `onChange`. */
async function locked<T>(deps: Omit<RecordDeps, "storage">, fn: () => T | Promise<T>): Promise<T> {
  try {
    return await (deps.withLock ? deps.withLock(fn) : runExclusive(`audren-in-doubt:${deps.scope}`, fn));
  } finally {
    deps.onChange?.();
  }
}

const sameRecord = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

/**
 * Writes the lists of records that are left and the outcomes of the others, inside the lock. First the outcomes, so that
 * nothing is lost in between; when they do not fit next to the records, in their place. False when this browser cannot
 * store them; then nothing changed.
 */
function replaceRecords(
  { storage, scope }: Pick<RecordDeps, "storage" | "scope">,
  left: { spends?: readonly InDoubtSpend[]; taps?: readonly InDoubtCardTap[] },
  outcomes: readonly PaymentOutcome[],
): boolean {
  const before = { spends: left.spends && loadInDoubtSpends(storage, scope), taps: left.taps && loadInDoubtTaps(storage, scope) };
  const write = ({ spends, taps }: typeof left) =>
    (!spends || saveInDoubtSpends(storage, scope, spends)) && (!taps || saveInDoubtTaps(storage, scope, taps));
  if (addOutcomes(storage, scope, outcomes)) return write(left);
  if (write(left) && addOutcomes(storage, scope, outcomes)) return true;
  write(before);
  return false;
}

/**
 * Ends records inside the lock. Without its stored outcome a record stays, and the next check ends it. Only a record
 * that is still exactly the one that was judged ends; one that another tab or a repeat changed in the meantime is left
 * alone. False when this browser could not store it.
 */
function endRecords({ storage, scope }: Pick<RecordDeps, "storage" | "scope">, spends: readonly Ended<InDoubtSpend>[], taps: readonly Ended<InDoubtCardTap>[]): boolean {
  const storedSpends = loadInDoubtSpends(storage, scope);
  const storedTaps = loadInDoubtTaps(storage, scope);
  const endedSpends = spends.filter((e) => storedSpends.some((s) => sameRecord(s, e.record)));
  const endedTaps = taps.filter((e) => storedTaps.some((s) => sameRecord(s, e.record)));
  if (endedSpends.length + endedTaps.length === 0) return true;
  return replaceRecords(
    { storage, scope },
    {
      ...(endedSpends.length > 0 ? { spends: storedSpends.filter((s) => !endedSpends.some((e) => e.record.nfHex === s.nfHex)) } : {}),
      ...(endedTaps.length > 0 ? { taps: storedTaps.filter((s) => !endedTaps.some((e) => sameRecord(s, e.record))) } : {}),
    },
    [...endedSpends, ...endedTaps].map((e) => e.outcome),
  );
}

/** Ends what a check found decided. A record that has to stay although its payment ended would stop the next payment for a false reason. */
async function endJudged(deps: RecordDeps, spends: readonly Ended<InDoubtSpend>[], taps: readonly Ended<InDoubtCardTap>[]): Promise<void> {
  if (spends.length + taps.length === 0 || (await locked(deps, () => endRecords(deps, spends, taps)))) return;
  throw new RecordNotStoredError("The new payment was not sent. This browser could not store how an earlier one ended");
}

/** Ids of what the user has not read yet and what stops the next payment: news of outcomes, and damaged records. */
export function unreadNewsIds(storage: ListStore, scope: string): Set<string> {
  return new Set([
    ...loadOutcomes(storage, scope).filter((o) => o.news?.stopsNext).map((o) => o.id),
    ...recordLists(scope).filter((l) => hasUnseenDamage(storage, l.key, l.accept)).map((l) => damagedListId(l.key)),
  ]);
}

/** Id of the notice that a stored list was found damaged. */
export const damagedListId = (key: string): string => `damaged:${key}`;

/** Drops the news of these outcomes, inside the lock. False when this browser could not store that. */
function withdrawNews({ storage, scope }: Pick<RecordDeps, "storage" | "scope">, ids: readonly string[]): boolean {
  const list = loadOutcomes(storage, scope);
  if (!list.some((o) => o.news && ids.includes(o.id))) return true;
  return saveOutcomes(storage, scope, list.map((o) => (ids.includes(o.id) ? { ...o, news: undefined } : o)));
}

function assertNewsRead({ storage, scope }: Pick<RecordDeps, "storage" | "scope">): void {
  const unread = [...unreadNewsIds(storage, scope)];
  if (unread.length > 0) throw new InDoubtBlockError(UNREAD_NEWS_TEXT, "unread_news", unread);
}

/** Stores how something ended that has no record here, such as a swap whose escrow is closed. */
export async function announceOutcome(deps: RecordDeps, outcome: Omit<PaymentOutcome, "atMs">): Promise<void> {
  const stored = await locked(deps, () => addOutcomes(deps.storage, deps.scope, [{ ...outcome, atMs: Date.now() }]));
  if (!stored) throw new RecordNotStoredError("This browser could not store how the swap ended");
}

/** The user has read the news of these outcomes, in whichever tab. What is still to be done for them stays. */
export const markNewsRead = (deps: RecordDeps, ids: readonly string[]): Promise<void> =>
  locked(deps, () => {
    if (!withdrawNews(deps, ids)) throw new RecordNotStoredError(NOTICE_NOT_STORED);
  });

/** Takes one follow-up off an outcome once it is done. */
export function markFollowUpDone(deps: RecordDeps, id: string, task: FollowUpTask): Promise<void> {
  return locked(deps, () => {
    const list = loadOutcomes(deps.storage, deps.scope);
    saveOutcomes(deps.storage, deps.scope, list.map((o) => (o.id === id ? { ...o, todo: o.todo.filter((t) => !sameRecord(t, task)) } : o)));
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

/** A payment that is still open and that no page is settling right now, for the user. */
export interface OpenPayment {
  id: string;
  text: string;
}

/** A payment's label inside a sentence. "Card" is a name and keeps its capital. */
const yours = (label: string): string => `your ${label.startsWith("Card") ? label : label.charAt(0).toLowerCase() + label.slice(1)}`;

/** What the wallet shows about its payments: those still open, and the unread news of those that ended. */
export function paymentNotices(storage: ListStore, scope: string): { open: OpenPayment[]; news: Array<{ id: string; text: string }> } {
  const settling = settlingHere.get(scope);
  const describe = (label: string, standing: RelayStanding) =>
    `${standing === "accepted" ? `${label} is on its way, but Solana does not show it yet.` : `It is not known yet whether ${yours(label)} went through.`} ` +
    "The wallet keeps checking and says here how it ended, within about 15 minutes. Do not send it again until then. Another device with the same seed does not know about it.";
  const open = [
    ...loadInDoubtSpends(storage, scope).map((e) => {
      const last = e.attempts[e.attempts.length - 1];
      return { id: spendRecordId(e.nfHex), label: last.label, standing: last.standing };
    }),
    ...loadInDoubtTaps(storage, scope).map((t) => ({ id: tapRecordId(t.cardPda, t.leafIdx), label: t.label, standing: t.standing })),
  ].filter((o) => !settling?.has(o.id) && o.standing !== "confirmed");
  return {
    open: open.map((o) => ({ id: o.id, text: describe(o.label, o.standing) })),
    news: loadOutcomes(storage, scope).flatMap((o) => (o.news ? [{ id: o.id, text: o.news.text }] : [])),
  };
}

const overlaps = (a: readonly string[], b: readonly string[]): boolean => a.some((x) => b.includes(x));

/** Recorded taps that can still pay one of `recipientIds`. A confirmed one has landed, and the user was told. */
const openTapsTo = ({ storage, scope }: Pick<RecordDeps, "storage" | "scope">, recipientIds: readonly string[]): InDoubtCardTap[] =>
  loadInDoubtTaps(storage, scope).filter((t) => t.standing !== "confirmed" && overlaps(t.recipientIds, recipientIds));

// =============================================================================
// Reconciling records with Solana
// =============================================================================

const ACCEPTED_WINDOW_MS = 45_000;
const REFUSED_WINDOW_MS = 12_000;
const SETTLEMENT_POLL_MS = 2_000;
const SPENT_UNATTRIBUTED_READS = 3;

/**
 * Adds to the evidence for each spent note which recorded proof spent it, where only its transaction can tell: a payment
 * without outputs leaves nothing else.
 */
function withTransactions(deps: SettlementDeps, entries: readonly InDoubtSpend[], evidence: readonly SpendEvidence[]): Promise<SpendEvidence[]> {
  return Promise.all(
    evidence.map(async (e, i) => {
      for (const [attemptIndex, a] of e.spent ? entries[i].attempts.entries() : []) {
        if (a.outputCommitmentsHex.length > 0 || !a.pays || !a.signatures) continue;
        const terms = a.signerBound ? null : { nullifiersHex: a.nullifiersHex, ...a.pays };
        const txSignature = await deps.findTransaction(a.signatures, terms).catch(() => null);
        if (txSignature) return { ...e, paidBy: { attemptIndex, txSignature } };
      }
      return e;
    }),
  );
}

/**
 * Brings the recorded notes up to date with Solana: what is decided ends, with its outcome stored for the user. Used by
 * the background check while anything is unresolved, and by the guard in front of every new payment. The background
 * check (`background`) leaves payments alone that this page is still settling itself.
 */
export async function reconcileInDoubtSpends(
  deps: SettlementDeps,
  spend: Pick<NewSpend, "nullifiersHex" | "intentKey"> | null,
  opts: { background?: boolean } = {},
): Promise<{
  verdict: SpendGuardVerdict;
  view: ChainView;
  /** False when Solana could not be read. */
  evidenceRead: boolean;
  /** True when a recorded note is spent and only a full ledger sync can say by which transaction. */
  needsFullLedger: boolean;
}> {
  const entries = loadInDoubtSpends(deps.storage, deps.scope);
  if (entries.length === 0) return { verdict: { kind: "clear" }, view: {}, evidenceRead: true, needsFullLedger: false };
  let read: { evidence: SpendEvidence[]; view: ChainView };
  try {
    read = await deps.readEvidence(entries);
    read.evidence = await withTransactions(deps, entries, read.evidence);
  } catch {
    const refersTo = entries.map((e) => spendRecordId(e.nfHex));
    return { verdict: { kind: "evidence_unavailable", message: EVIDENCE_UNAVAILABLE_TEXT, refersTo }, view: {}, evidenceRead: false, needsFullLedger: false };
  }
  const { ended, verdict, needsFullLedger } = judgeInDoubtSpends({
    entries,
    evidence: read.evidence,
    view: read.view,
    spend,
    atMs: nowOf(deps),
    settling: opts.background ? settlingHere.get(deps.scope) : undefined,
  });
  await endJudged(deps, ended, []);
  return { verdict, view: read.view, evidenceRead: true, needsFullLedger };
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

type DecidedTap = Exclude<TapResolution, { state: "alive" }>;

/** What is stored and told once it is known how a recorded tap ended. */
function outcomeOfTap(tap: InDoubtCardTap, res: DecidedTap, atMs: number): PaymentOutcome {
  const { label } = tap;
  const history = "Look at the Card's history on Solscan before you pay again.";
  const undetermined = {
    unreadable: `It is not known whether ${yours(label)} went through: it can no longer land, but the wallet could not read this Card from Solana. ${history}`,
    closed: `It is not known whether ${yours(label)} went through: the Card was closed before Solana showed this payment. ${history}`,
    overtaken: `It is not known whether ${yours(label)} went through: a later payment from this Card came first, for example from another device with the same seed. It can no longer land. ${history}`,
  };
  const told: Pick<PaymentOutcome, "state" | "news"> =
    // The user was told when the wallet's own transaction was confirmed, and only the counter was still to be read.
    tap.standing === "confirmed" && res.state !== "expired"
      ? { state: "landed" }
      : res.state === "landed"
        ? { state: "landed", news: { text: `${label} went through: Solana shows it. Do not send it again.`, stopsNext: true } }
        : res.state === "expired"
          ? { state: "expired", news: { text: `${label} did not go through and can no longer land. ${sendAgainText(tap.reason)}`, stopsNext: false } }
          : { state: "unknown", news: { text: undetermined[res.why], stopsNext: true } };
  return { id: tapRecordId(tap.cardPda, tap.leafIdx), ...told, todo: [], atMs };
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

/**
 * Brings every recorded tap up to date with Solana, card by card: what is decided ends, with its outcome stored for the
 * user. A card that cannot be read leaves its records as they are.
 */
export async function reconcileInDoubtTaps(deps: SettlementDeps, opts: { background?: boolean } = {}): Promise<{ asOfSlot?: bigint }> {
  const settling = opts.background ? settlingHere.get(deps.scope) : undefined;
  const taps = loadInDoubtTaps(deps.storage, deps.scope).filter((t) => !settling?.has(tapRecordId(t.cardPda, t.leafIdx)));
  const ended: Ended<InDoubtCardTap>[] = [];
  let asOfSlot: bigint | undefined;
  for (const cardPda of new Set(taps.map((t) => t.cardPda))) {
    const view = await deps.readCard(cardPda).catch(() => null);
    if (!view) continue;
    asOfSlot = view.asOfSlot ?? asOfSlot;
    for (const tap of taps.filter((t) => t.cardPda === cardPda)) {
      const res = resolveTap(tap, view);
      if (res.state !== "alive") ended.push({ record: tap, outcome: outcomeOfTap(tap, res, nowOf(deps)) });
    }
  }
  await endJudged(deps, [], ended);
  return asOfSlot !== undefined ? { asOfSlot } : {};
}

const nowOf = (deps: Pick<SettlementDeps, "now">): number => (deps.now ?? Date.now)();

export const UNRESOLVED_CHECK_MS = 15_000;

interface WatchTimers {
  set(fn: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

/** How often an open page looks whether the pool has moved on, and how long it waits at most after reads that failed. */
export const POOL_LOOK_MS = 30_000;
const POOL_LOOK_MAX_MS = 8 * POOL_LOOK_MS;

export interface PoolLook {
  /** Whether this is a time to look: the page is visible and nothing runs on it. */
  allowed(): boolean;
  /** Reads whether the pool has moved on since the wallet was read, and refreshes it if so. False when that failed. */
  look(): Promise<boolean>;
  /** Calls `fn` whenever the page becomes visible again. Returns what ends that. */
  onVisible(fn: () => void): () => void;
}

/**
 * The one watch of an open wallet. Every `UNRESOLVED_CHECK_MS` it asks Solana about unresolved payments, vault proofs and
 * Card taps alike, while there are any. This is what the sentence "the wallet keeps checking" rests on. How a payment
 * ended is stored, not handed to `onCheck`, so nothing is lost when a page or its watch goes away. Every `POOL_LOOK_MS`
 * it looks for anything new in the pool, such as a payment to this wallet. Returns a function that stops the watch;
 * nothing is read or scheduled after it is called.
 */
export function watchWallet(
  deps: SettlementDeps,
  onCheck: (found: {
    /** False when Solana could not be read for the recorded vault payments. */
    evidenceRead: boolean;
    /** Context slots of the reads, for the wallet's slot history. */
    slots: bigint[];
    /** True when a recorded note is spent and only a full ledger sync can say by which transaction. */
    needsFullLedger: boolean;
  }) => void,
  pool: PoolLook,
  timers: WatchTimers = { set: (fn, ms) => setTimeout(fn, ms), clear: (h) => clearTimeout(h as ReturnType<typeof setTimeout>) },
): () => void {
  let stopped = false;
  let handle: unknown = null;
  let lookAt = nowOf(deps) + POOL_LOOK_MS;
  let failedLooks = 0;
  const lookAtPool = async () => {
    const startedAt = nowOf(deps);
    if (startedAt < lookAt || !pool.allowed()) return;
    lookAt = Infinity;
    failedLooks = (await pool.look().catch(() => false)) ? 0 : failedLooks + 1;
    // From the start of this look: from its end, the next one would just miss the check that is due then.
    lookAt = startedAt + Math.min(POOL_LOOK_MS * 2 ** failedLooks, POOL_LOOK_MAX_MS);
  };
  const check = async () => {
    handle = null;
    void lookAtPool();
    try {
      if (liveRecordIds(deps.storage, deps.scope).size > 0) {
        const [spends, taps] = await Promise.all([
          reconcileInDoubtSpends(deps, null, { background: true }),
          reconcileInDoubtTaps(deps, { background: true }),
        ]);
        if (stopped) return;
        onCheck({
          evidenceRead: spends.evidenceRead,
          slots: [spends.view.asOfSlot, taps.asOfSlot].filter((slot): slot is bigint => slot !== undefined),
          needsFullLedger: spends.needsFullLedger,
        });
      }
    } catch {
      // A check that failed (storage or lock trouble) is tried again; the records are still there.
    }
    if (!stopped) handle = timers.set(() => void check(), UNRESOLVED_CHECK_MS);
  };
  handle = timers.set(() => void check(), UNRESOLVED_CHECK_MS);
  const stopListening = pool.onVisible(() => void lookAtPool());
  return () => {
    stopped = true;
    stopListening();
    if (handle !== null) timers.clear(handle);
  };
}

/** Throws when a recorded payment to one of `recipientIds` can still land. Runs after both record kinds were reconciled. */
function assertRecipientFree(deps: SettlementDeps, recipientIds: readonly string[], view: ChainView, exempt: (id: string) => boolean): void {
  const spends = loadInDoubtSpends(deps.storage, deps.scope).filter(
    (e) => overlaps(e.recipientIds, recipientIds) && !exempt(spendRecordId(e.nfHex)),
  );
  const taps = openTapsTo(deps, recipientIds);
  if (spends.length === 0 && taps.length === 0) return;
  const ids = [...spends.map((e) => spendRecordId(e.nfHex)), ...taps.map((t) => tapRecordId(t.cardPda, t.leafIdx))];
  const windows: LandingWindow[] = [
    ...spends.flatMap((e) => e.attempts.filter((a) => !attemptCannotLand(a, view)).map(attemptWindow)),
    ...taps.map((t): LandingWindow => ({ kind: "slot", slot: BigInt(t.expirySlot) })),
  ];
  // Nothing can land any more, but how the earlier payment ended is not known yet.
  if (windows.length === 0) throw new InDoubtBlockError(EVIDENCE_UNAVAILABLE_TEXT, "evidence_unavailable", ids);
  const labels = [...spends.map((e) => e.attempts[e.attempts.length - 1].label), ...taps.map((t) => t.label)];
  throw new InDoubtBlockError(describeSameRecipient(labels, latestWindow(windows), view), "same_recipient", ids);
}

/** Throws while a tap from this Card is recorded: until its counter was read, no other tap may be signed with the same index. */
function assertCardFree(deps: Pick<RecordDeps, "storage" | "scope">, cardPda: string, view: ChainView): void {
  const taps = loadInDoubtTaps(deps.storage, deps.scope).filter((t) => t.cardPda === cardPda);
  if (taps.length === 0) return;
  const ids = taps.map((t) => tapRecordId(t.cardPda, t.leafIdx));
  const open = taps.filter((t) => t.standing !== "confirmed");
  if (open.length === 0) {
    const text = `The new payment was not sent. ${taps[0].label} went through, but the wallet could not read this Card from Solana since, and it has to before the Card can pay again. Try again shortly.`;
    throw new InDoubtBlockError(text, "card_unread", ids);
  }
  const until = latestWindow(open.map((t) => ({ kind: "slot", slot: BigInt(t.expirySlot) })));
  throw new InDoubtBlockError(describeMayStillLand(open.map((t) => t.label), until, view), "may_still_land", ids);
}

/** Refuses a new vault spend that could pay next to an unresolved or unread earlier payment. Throws `InDoubtBlockError`. */
export async function guardNewSpend(deps: SettlementDeps, spend: NewSpend): Promise<void> {
  const { verdict, view } = await reconcileInDoubtSpends(deps, spend);
  await reconcileInDoubtTaps(deps);
  assertNewsRead(deps);
  if (verdict.kind !== "clear") throw new InDoubtBlockError(verdict.message, verdict.kind, verdict.refersTo);
  const own = new Set(spend.nullifiersHex.map((h) => spendRecordId(h.toLowerCase())));
  // The same payment from the same note is the one repeat that cannot pay twice.
  assertRecipientFree(deps, spend.recipientIds, view, (id) => own.has(id));
}

/** Refuses a new tap that could pay next to an unresolved or unread earlier payment. Throws `InDoubtBlockError`. */
export async function guardNewTap(deps: SettlementDeps, tap: { cardPda: string; recipientIds: readonly string[] }): Promise<void> {
  const taps = await reconcileInDoubtTaps(deps);
  const spends = await reconcileInDoubtSpends(deps, null);
  assertNewsRead(deps);
  const view: ChainView = taps.asOfSlot !== undefined ? { asOfSlot: taps.asOfSlot } : {};
  assertCardFree(deps, tap.cardPda, view);
  // A vault payment that could not be read stays recorded, and blocks this tap only when it pays the same recipient.
  assertRecipientFree(deps, tap.recipientIds, spends.view.asOfSlot !== undefined ? spends.view : view, () => false);
}

// =============================================================================
// Vault spends: hand-off and settlement
// =============================================================================

/**
 * What a settled payment's confirmation rests on. Anything stored about the payment records this:
 * - `own_outputs`: the notes this proof creates are on chain;
 * - `own_transaction`: the wallet's RPC shows the settling transaction, and the wallet signed it itself or found in it
 *   what it asked for;
 * - `spent_note_only`: the note is spent and the proof creates no note, so nothing on chain ties the
 *   spend to this payment rather than to another spend of the same note.
 */
export type SpendConfirmation = "own_outputs" | "own_transaction" | "spent_note_only";

/**
 * What a call that settled a payment knows about it. Every ended payment also has a stored outcome under `id`, whose
 * news the caller marks as read (`markNewsRead`) once it has shown the result itself.
 */
type SpendSettlement = { id: string } & (
  /**
   * Solana shows this proof's own outputs, or its transaction. `signatures`: the transactions of this payment.
   * `namedByGateway`: the one the gateway names for a payment its outputs prove. The wallet has not read that one.
   */
  | ({ outcome: "landed"; signatures: string[]; namedByGateway?: string } & Pick<StoredConfirmation, "confirmedBy">)
  /** The same payment landed through an earlier proof; this proof can no longer land. */
  | { outcome: "earlier_landed"; earlierLabel: string }
  /**
   * The funds were spent and the proof creates no note of its own. Shown as a completed payment with
   * `SPENT_NOTE_ONLY_CAVEAT`; kept apart from `landed` wherever the payment is recorded. `refused`: whoever got it
   * reported that it was not completed. That is no completed payment, and the stored news says what to check.
   */
  | { outcome: "unattributable"; refused: boolean }
  /** It did not go through. The stored news says so and what to do next. */
  | { outcome: "not_paid" }
  /** Not known yet. The record stays, and the background check ends it. `accepted`: whoever got it took it. */
  | { outcome: "open"; accepted: boolean }
);

/**
 * What a receipt or any other stored record may say about a settled payment: what its confirmation
 * rests on, and a transaction signature only when the wallet computed it for a transaction it signed
 * itself, or read that transaction and found this payment in it.
 */
export interface StoredConfirmation {
  confirmedBy: SpendConfirmation;
  txSignature?: string;
}

export interface SettlingTx {
  signature: string;
  lastValidBlockHeight: bigint;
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
   * with its signature and the block height after which it cannot land. A rejection stops the broadcast.
   */
  settling(tx: SettlingTx): Promise<void>;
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
    pays?: Payout;
    sinceNfCount: number;
    sinceNextSeq: number;
    validUntilSlot: bigint;
    label: string;
    viaGateway: boolean;
    /** True when the proof is bound to a signer only this wallet holds (Direct Self-Pay). */
    signerBound: boolean;
    send: (handOff: SpendHandOff) => Promise<{ status: string; signatures: string[] }>;
    describeFailure: (err: unknown) => string;
    /** What has to be done once it is known whether this proof landed. Stored with it, so any tab can do it later. */
    followUps?: FollowUp[];
  },
): Promise<SpendSettlement> {
  const now = () => nowOf(deps);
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
    ...(p.pays ? { pays: p.pays } : {}),
    validUntilSlot: p.validUntilSlot.toString(),
    signerBound: p.signerBound,
    label: p.label,
    standing: "pending",
    viaGateway: p.viaGateway,
    createdAtMs: now(),
    ...(p.followUps?.length ? { followUps: p.followUps } : {}),
  };
  const id = spendRecordId(nfHex);
  const ownEntry = (): InDoubtSpend => ({
    nfHex,
    intentKey: p.intentKey,
    recipientIds: [...p.recipientIds],
    sinceNfCount: p.sinceNfCount,
    sinceNextSeq: p.sinceNextSeq,
    attempts: [attempt],
    room: ROOM,
  });
  /** The whole record as this call last saw it stored, kept for when another reader removes it. */
  let lastSeen: InDoubtSpend = ownEntry();
  let recorded = false;
  let settlingSigned = false;
  let settled = () => {};
  const isMine = (a: SpendAttempt) => a.createdAtMs === attempt.createdAtMs && sameRecord(a.outputCommitmentsHex, attempt.outputCommitmentsHex);
  /** The stored record, if no other tab has ended it. `lastSeen` is then the same with all this page knows of its own attempt. */
  const readMine = (): InDoubtSpend | undefined => {
    const stored = loadInDoubtSpends(deps.storage, deps.scope).find((e) => e.nfHex === nfHex && e.attempts.some(isMine));
    if (stored) lastSeen = { ...stored, attempts: stored.attempts.map((a) => (isMine(a) ? attempt : a)) };
    return stored;
  };
  const updateMine = (change: Partial<SpendAttempt>): Promise<boolean> =>
    locked(deps, () => {
      Object.assign(attempt, change);
      const list = loadInDoubtSpends(deps.storage, deps.scope);
      const entry = list.find((e) => e.nfHex === nfHex);
      const index = entry ? entry.attempts.findIndex(isMine) : -1;
      if (!entry || index === -1) return false;
      const before = JSON.stringify(entry.attempts[index]).length;
      entry.attempts[index] = { ...entry.attempts[index], ...change };
      entry.room = entry.room?.slice(Math.max(0, JSON.stringify(entry.attempts[index]).length - before));
      return saveInDoubtSpends(deps.storage, deps.scope, list);
    });

  const handOff: SpendHandOff = {
    leaving: () =>
      locked(deps, () => {
        if (recorded) return;
        const list = loadInDoubtSpends(deps.storage, deps.scope);
        // The guard lets a payment pass only when nothing it could land next to is recorded, so whatever is
        // there now came from another tab since: any vault payment other than this one from one of its notes,
        // or a Card tap to the same recipient.
        const existing = list.find((e) => e.nfHex === nfHex);
        // How a payment of another tab ended may have become known since as well, and its notes may be those of this one.
        assertNewsRead(deps);
        const used = recentlySpent(deps.storage, deps.scope, now());
        if (nullifiers.some((h) => used.has(h))) throw new InDoubtBlockError(FUNDS_USED_TEXT, "funds_used", []);
        const foreign = [
          ...list.filter((e) => !nullifiers.includes(e.nfHex) || e.intentKey !== p.intentKey).map((e) => spendRecordId(e.nfHex)),
          ...openTapsTo(deps, p.recipientIds).map((t) => tapRecordId(t.cardPda, t.leafIdx)),
        ];
        if (foreign.length > 0) throw new InDoubtBlockError(STARTED_IN_ANOTHER_TAB_TEXT, "may_still_land", foreign);
        const mine: InDoubtSpend = existing
          ? { ...existing, recipientIds: [...new Set([...existing.recipientIds, ...p.recipientIds])], attempts: [...existing.attempts, attempt], room: ROOM }
          : ownEntry();
        const next = existing ? list.map((e) => (e === existing ? mine : e)) : [...list, mine];
        if (!saveInDoubtSpends(deps.storage, deps.scope, next)) throw new RecordNotStoredError();
        // Sent again: that an earlier attempt with these funds expired is no news any more.
        withdrawNews(deps, nullifiers.map(spendRecordId));
        lastSeen = mine;
        recorded = true;
        settled = markSettling(deps.scope, id);
      }),
    settling: async (tx) => {
      if (!recorded) throw new Error("The payment was not recorded before its settling transaction.");
      const signatures = [...(attempt.signatures ?? []), tx.signature].slice(-MAX_NAMED);
      if (!(await updateMine({ lastValidBlockHeight: tx.lastValidBlockHeight.toString(), signatures }))) throw new RecordNotStoredError();
      settlingSigned = true;
    },
  };

  /**
   * Ends the record as `end` says for the attempts it holds. When another tab has ended it already, that the funds were
   * spent is told once more from here: only this page knows its transaction, or that the payment was refused. A doubt
   * does not replace that the other tab saw this payment land; then this returns what that tab stored. The answer to
   * the user does not depend on whether the outcome is stored.
   */
  const endMine = (end: (entry: InDoubtSpend) => PaymentOutcome): Promise<PaymentOutcome | null> =>
    locked(deps, () => {
      const stored = readMine();
      const outcome = end(lastSeen);
      const seenLanded = loadOutcomes(deps.storage, deps.scope).find((o) => o.id === id && o.state === "landed");
      if (stored) endRecords(deps, [{ record: stored, outcome }], []);
      else if (outcome.state === "unknown" && seenLanded) return seenLanded;
      else if (outcome.spentHex) addOutcomes(deps.storage, deps.scope, [outcome]);
      return null;
    }).catch(() => null);
  /** Takes this attempt off the record: only this wallet could have submitted it, and it never will. */
  const abandonMine = (): Promise<unknown> =>
    locked(deps, () => {
      const next = loadInDoubtSpends(deps.storage, deps.scope).map((e) => (e.nfHex === nfHex ? { ...e, attempts: e.attempts.filter((a) => !isMine(a)) } : e));
      const todo = tasksOf([attempt], () => false);
      replaceRecords(deps, { spends: next.filter((e) => e.attempts.length > 0) }, todo.length > 0 ? [{ id, state: "failed", todo, atMs: now() }] : []);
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
        await abandonMine();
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
      const { signatures } = report;
      const txSignature = signatures[signatures.length - 1];
      await endMine((entry) => outcomeOfSpend(entry, { state: "landed", attemptIndex: entry.attempts.findIndex(isMine), txSignature }, now()));
      return { id, outcome: "landed", confirmedBy: "own_transaction", signatures };
    }

    const named = report.accepted ? report.signatures.slice(-MAX_NAMED) : [];
    await updateMine(
      report.accepted ? { standing: "accepted", ...(named.length > 0 ? { signatures: named } : {}) } : { standing: "refused", reason: report.text },
    ).catch(() => false);
    const deadline = now() + (report.accepted ? ACCEPTED_WINDOW_MS : REFUSED_WINDOW_MS);
    /** Consecutive reads that showed the note spent without showing by which proof. */
    let spentUnattributed = 0;
    for (;;) {
      // When another tab already ended the stored record, the question is still asked of Solana, for the record as
      // it was last seen.
      readMine();
      const entry = lastSeen;
      // An unusable RPC answer is "not seen yet", never a verdict.
      const read = await deps.readEvidence([entry]).catch(() => null);
      const res: SpendResolution | null = read && resolveSpend(entry, (await withTransactions(deps, [entry], read.evidence))[0], read.view);
      spentUnattributed = res?.state === "spent_unattributed" ? spentUnattributed + 1 : 0;
      if (res && res.state !== "alive" && res.state !== "spent_unattributed") {
        const seenLanded = await endMine((ended) => outcomeOfSpend(ended, res, now()));
        if (res.state === "expired" || res.state === "spent_elsewhere") return { id, outcome: "not_paid" };
        if (seenLanded) {
          const { confirmedBy, txSignature } = seenLanded.confirmation ?? confirmationOf({});
          return seenLanded.landedAttemptMs === attempt.createdAtMs
            ? { id, outcome: "landed", confirmedBy, signatures: txSignature ? [txSignature] : [] }
            : { id, outcome: "earlier_landed", earlierLabel: p.label };
        }
        if (res.state === "spent_unattributable") return { id, outcome: "unattributable", refused: !report.accepted };
        const winner = entry.attempts[res.attemptIndex];
        if (!isMine(winner)) return { id, outcome: "earlier_landed", earlierLabel: winner.label };
        const { confirmedBy, txSignature } = confirmationOf(res);
        const namedByGateway = txSignature ? undefined : named[named.length - 1];
        return { id, outcome: "landed", confirmedBy, signatures: txSignature ? [txSignature] : [], ...(namedByGateway ? { namedByGateway } : {}) };
      }
      // Outputs of a spend show up within a read or two. After that, only a full ledger sync can say whether
      // this proof or something else spent the note; the record stays and that sync settles it.
      if (spentUnattributed >= SPENT_UNATTRIBUTED_READS) break;
      if (now() + SETTLEMENT_POLL_MS > deadline) break;
      await sleep(SETTLEMENT_POLL_MS);
    }
    return { id, outcome: "open", accepted: report.accepted };
  } finally {
    settled();
    deps.onChange?.();
  }
}

/**
 * The order of events on the self-paid route, where the wallet itself publishes the proof in one or more
 * transactions and then signs the one that settles.
 *
 * - `beforeProofBytes` is awaited before every transaction that carries proof bytes; the hand-off
 *   (`SpendHandOff.leaving`) runs once, before the first of them.
 * - `beforeSettlement` is awaited before the settling transaction is sent. It can be passed once, and
 *   once more after each `settlementFailed`. The recorded block height never goes down, so once it has passed,
 *   nothing this signer sent can settle the spend. Every settling transaction spends the same note, so Solana
 *   accepts at most one of them, also when a failure was reported wrongly.
 */
export function createSelfPayGate(hooks: {
  onProofPublish?: () => Promise<void>;
  onSettlementBroadcast?: (tx: SettlingTx) => Promise<void> | void;
}): {
  beforeProofBytes(): Promise<void>;
  beforeSettlement(tx: SettlingTx): Promise<void>;
  /** The settling transaction sent last was refused, so a replacement may be sent. */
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
    async beforeSettlement(tx) {
      if (settlementClaimed) throw new Error("This temporary signer has already sent its settling transaction.");
      settlementClaimed = true;
      if (tx.lastValidBlockHeight > lastHeight) lastHeight = tx.lastValidBlockHeight;
      await beforeProofBytes();
      await hooks.onSettlementBroadcast?.({ signature: tx.signature, lastValidBlockHeight: lastHeight });
    },
    settlementFailed() {
      settlementClaimed = false;
    },
  };
}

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
 * that tree. Such a refusal (7141, 7151) spends nothing and leaves the verified proof in place, so the wallet
 * builds the instructions again from a fresh ledger and signs a replacement with a higher priority fee. It stops when
 * the proof is about to expire or after `MAX_SETTLE_TRIES` transactions, and signs none once `MAX_SETTLE_RETRY_MS`
 * are over. Every other failure is the caller's.
 */
export async function settleSelfPaidSpend(p: {
  rpc: Pick<SolanaRpcClient, "getLatestBlockhash" | "sendRawTransaction" | "confirmTransaction" | "getSlot">;
  gate: Pick<ReturnType<typeof createSelfPayGate>, "beforeSettlement" | "settlementFailed">;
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
    const built = buildAndSignV1Transaction({
      feePayer: p.signer,
      recentBlockhash: latest.blockhash,
      instructions,
      config: { ...p.config, priorityFeeLamports },
    });
    await p.gate.beforeSettlement({ signature: built.signature, lastValidBlockHeight: BigInt(latest.lastValidBlockHeight) });
    try {
      // The signature is computed here, so the RPC's reply cannot name another transaction.
      const signature = await p.rpc.sendRawTransaction(built.wireBytes, { expectedSignature: built.signature });
      const { slot } = await p.rpc.confirmTransaction(signature, { commitment: "confirmed" });
      return { signature, slot };
    } catch (err) {
      if (p.validUntilSlot === undefined || !isLedgerMovedOn(err)) throw err;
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

/** How often one proof is handed to a gateway that lost the race for the ledger. */
const MAX_GATEWAY_SENDS = 3;

/**
 * Hands a vault proof to a gateway: the record first, then the request. When other payments changed the ledger before
 * the gateway could settle, the same proof goes out again at once, with what `build(true)` reads from the ledger then.
 */
export function sendSpendThroughGateway(
  gateway: WalletGateway,
  build: (retry: boolean) => Promise<GatewayRelayVaultRequest>,
): (handOff: SpendHandOff) => Promise<{ status: string; signatures: string[] }> {
  return async (handOff) => {
    let body = await build(false);
    await handOff.leaving();
    for (let sends = 1; ; sends++) {
      try {
        const { status, signatures, finalSignature } = await gatewayRelay(gateway).relayVault(body);
        return { status, signatures: finalSignature ? [...signatures.filter((s) => s !== finalSignature), finalSignature] : signatures };
      } catch (err) {
        if (sends >= MAX_GATEWAY_SENDS || !gatewayLedgerMoved(err)) throw err;
        // Without a fresh ledger the gateway's answer is what the person has to hear.
        body = await build(true).catch(() => { throw err; });
      }
    }
  };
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

/** As `SpendSettlement`, for a tap. */
type TapSettlement = { id: string; leafIdx: number } & (
  /**
   * `own_transaction`: as for a spend. `card_counter`: the card's counter stands just past this tap, which a
   * tap signed with the same seed on another device would show as well.
   */
  | { outcome: "landed"; confirmedBy: "own_transaction" | "card_counter"; signatures: string[] }
  /** It did not go through, or nobody can tell any more. The stored news says which and what to do next. */
  | { outcome: "not_paid" }
  | { outcome: "open"; accepted: boolean }
);

/**
 * The one path by which a Spending Card tap leaves the wallet: fee gate, guard, durable record,
 * hand-off, then the outcome read from the card's on-chain counter.
 */
export async function relayAndSettleTap(
  deps: SettlementDeps,
  p: {
    assertFeeAllowed: () => void;
    cardPda: string;
    pays: Payout;
    recipientIds: readonly string[];
    label: string;
    viaGateway: boolean;
    send: (handOff: TapHandOff) => Promise<{ status: string; signatures: string[] }>;
    describeFailure: (err: unknown) => string;
  },
): Promise<TapSettlement> {
  const now = () => nowOf(deps);
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  p.assertFeeAllowed();
  await guardNewTap(deps, p);

  const left: { tap: InDoubtCardTap | null } = { tap: null };
  let settled = () => {};
  const isMine = (e: InDoubtCardTap) => left.tap !== null && e.cardPda === left.tap.cardPda && e.leafIdx === left.tap.leafIdx;
  /** Changes or removes the record. One that another tab has ended meanwhile stays gone. */
  const replaceMine = (next: InDoubtCardTap | null): Promise<boolean> =>
    locked(deps, () => {
      const list = loadInDoubtTaps(deps.storage, deps.scope);
      return list.some(isMine) && saveInDoubtTaps(deps.storage, deps.scope, list.flatMap((e) => (!isMine(e) ? [e] : next ? [next] : [])));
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
          room: ROOM,
        };
        // The guard passed, so what is there now came from another tab since: a tap from this Card, or any
        // payment to this recipient.
        const foreign = [
          ...openTapsTo(deps, p.recipientIds).map((e) => tapRecordId(e.cardPda, e.leafIdx)),
          ...loadInDoubtSpends(deps.storage, deps.scope)
            .filter((e) => overlaps(e.recipientIds, p.recipientIds))
            .map((e) => spendRecordId(e.nfHex)),
        ];
        assertNewsRead(deps);
        assertCardFree(deps, p.cardPda, {});
        if (foreign.length > 0) throw new InDoubtBlockError(STARTED_IN_ANOTHER_TAB_TEXT, "may_still_land", foreign);
        if (!saveInDoubtTaps(deps.storage, deps.scope, [...loadInDoubtTaps(deps.storage, deps.scope), record])) throw new RecordNotStoredError();
        const id = tapRecordId(record.cardPda, record.leafIdx);
        // The same one-time index again: that an earlier tap with it expired is no news any more.
        withdrawNews(deps, [id]);
        left.tap = record;
        settled = markSettling(deps.scope, id);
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

    const { leafIdx } = tap;
    const id = tapRecordId(tap.cardPda, leafIdx);
    const signatures = report.accepted ? report.signatures : [];
    const ownTransaction = report.accepted && !p.viaGateway;
    const deadline = now() + (report.accepted ? ACCEPTED_WINDOW_MS : REFUSED_WINDOW_MS);
    for (;;) {
      const view = await deps.readCard(p.cardPda).catch(() => null);
      const res: TapResolution = view ? resolveTap(tap, view) : { state: "alive" };
      if (res.state !== "alive") {
        const outcome = outcomeOfTap(tap, res, now());
        await locked(deps, () => endRecords(deps, [], [{ record: tap, outcome }])).catch(() => false);
        if (res.state !== "landed") return { id, leafIdx, outcome: "not_paid" };
        if (ownTransaction) return { id, leafIdx, outcome: "landed", confirmedBy: "own_transaction", signatures };
        const txSignature = await deps.findTransaction(signatures, { cardPda: p.cardPda, leafIdx, ...p.pays }).catch(() => null);
        return { id, leafIdx, outcome: "landed", ...(txSignature ? { confirmedBy: "own_transaction", signatures: [txSignature] } : { confirmedBy: "card_counter", signatures: [] }) };
      }
      if (now() + SETTLEMENT_POLL_MS > deadline) break;
      await sleep(SETTLEMENT_POLL_MS);
    }
    // The record stays until the counter is read: until then no other tap may be signed with this index. When the
    // wallet's own RPC confirmed the transaction the wallet sent itself, the tap landed all the same.
    const standing = ownTransaction ? "confirmed" : report.accepted ? "accepted" : "refused";
    const learned = { standing, ...(report.accepted ? {} : { reason: report.text }) } as const;
    await replaceMine({ ...tap, ...learned, room: tap.room?.slice(JSON.stringify(learned).length) }).catch(() => false);
    return ownTransaction
      ? { id, leafIdx, outcome: "landed", confirmedBy: "own_transaction", signatures }
      : { id, leafIdx, outcome: "open", accepted: report.accepted };
  } finally {
    settled();
    deps.onChange?.();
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
 * unspent it moves the tail-read starting point forward so later tail reads stay short. Only a record that
 * is still the one judged here ends.
 */
export async function applyLedgerSnapshot(
  deps: SettlementDeps,
  ledger: {
    nfCount: number;
    hasNullifier(nfHex: string): boolean;
    /** Output commitments (lowercase hex) present among leaves at positions `>= sinceNextSeq`. */
    outputsSince(sinceNextSeq: number, commitmentsHex: readonly string[]): Set<string>;
  },
): Promise<void> {
  const entries = loadInDoubtSpends(deps.storage, deps.scope);
  const evidence = await withTransactions(
    deps,
    entries,
    entries.map((e): SpendEvidence => {
      const spentInputs = new Set([e.nfHex, ...e.attempts.flatMap((a) => a.nullifiersHex)].filter((h) => ledger.hasNullifier(h)));
      return spentInputs.has(e.nfHex)
        ? { spent: true, outputsOnChain: ledger.outputsSince(e.sinceNextSeq, e.attempts.flatMap((a) => a.outputCommitmentsHex)), spentInputs }
        : { spent: false, outputsOnChain: null, spentInputs };
    }),
  );
  await locked(deps, () => {
    const { ended } = judgeInDoubtSpends({ entries, evidence, view: {}, spend: null, atMs: Date.now(), settling: settlingHere.get(deps.scope) });
    endRecords(deps, ended, []);
    const left = loadInDoubtSpends(deps.storage, deps.scope);
    const moved = left.map((e) => (ledger.hasNullifier(e.nfHex) || ledger.nfCount <= e.sinceNfCount ? e : { ...e, sinceNfCount: ledger.nfCount }));
    if (!sameRecord(left, moved)) saveInDoubtSpends(deps.storage, deps.scope, moved);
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

/**
 * Ends records at the user's explicit request. The wallet stops guarding against those payments landing later, but
 * nobody knows that they will not: a claim link keeps its number, so that no later payment goes into the same link.
 */
export function discardInDoubtSpends(deps: RecordDeps, nfHexes: readonly string[]): Promise<void> {
  return locked(deps, () => {
    const doomed = loadInDoubtSpends(deps.storage, deps.scope).filter((e) => nfHexes.includes(e.nfHex));
    const ended = doomed.map((record): Ended<InDoubtSpend> => ({
      record,
      outcome: { id: spendRecordId(record.nfHex), state: "unknown", todo: tasksOf(record.attempts, () => null), atMs: Date.now() },
    }));
    if (!endRecords(deps, ended, [])) throw new RecordNotStoredError("The record was not discarded. This browser could not store the change");
  });
}

/** Hex form of a nullifier or commitment for records. */
export function recordHex(bytes: Uint8Array): string {
  return bytesToHex(bytes).toLowerCase();
}
