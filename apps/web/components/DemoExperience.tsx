"use client";

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { cardRentReader } from "@/lib/card-rent";
import { CardReclaim } from "./demo/CardReclaim";
import { useMergeQuote } from "./demo/useMergeQuote";
import { previewSpend, usePaymentQuote } from "./demo/usePaymentQuote";
import { CardIssuerFee, DirectAdvance, FeeQuoteIssue, ShieldSetupRent } from "./demo/WalletFees";
import { ReceivingDirectory, type DirectoryReview } from "./demo/ReceivingDirectory";
import { WalletCopyButton } from "./demo/WalletCopyButton";
import { WatchOnlyKeyExport } from "./demo/WatchOnlyKeyExport";
import {
  cardActions, cardIssuerEstimate, carriesClaimLink, checkAmount, checkReference, directProofAdvance, DIRECT_TOKEN_TAP, directFundingShortfall, formatBalance, holdsClaimLink, issuerFeeAsShown,
  maxShieldDebit, netShieldCredit, nextWalletSession, parseStrictSlippageBps, quotedDebit, shieldLimit, SHIELD_SOL_RESERVE,
  type TransferFee,
} from "@/lib/wallet-input";
import { FieldError, fieldFeedback, MintField, useScopedState } from "./demo/WalletField";
import { useRouter, useSearchParams } from "next/navigation";
import {
  AlertCircle,
  ArrowDownToLine,
  ArrowLeftRight,
  ArrowRight,
  ArrowUpFromLine,
  ArrowUpRight,
  Cpu,
  CreditCard,
  Download,
  KeyRound,
  Link2,
  Loader2,
  RefreshCw,
  Send,
  ShieldCheck,
  Upload,
  Wallet,
} from "lucide-react";
import {
  ASSET_KIND,
  AudrenLedgerState,
  AudrenSwapRouter,
  PqSpendingCard,
  AudrenWallet,
  CARD_FLAGS,
  CARD_ACCOUNT_SIZE,
  LEAF_PAGE_SIZE,
  CH_DIR_INIT_TO_RESP,
  COMPACT_MEMO_CAP,
  CT_PAGE_SIZE,
  CT_REC_HDR,
  ContactChannelBook,
  PAUSE_STATE,
  SPEND_FLAGS,
  SPL_TOKEN_PROGRAM_ID,
  STEALTH_XWING_MAIL_LEN,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  TKT_FLAGS,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
  HTTP_DEFAULT_TIMEOUT_MS,
  IMT_SHARD_SIZE,
  DEFI_TICKET_SIZE,
  assetVaultPda,
  associatedTokenAddress,
  buildAndSignV1Transaction,
  buildCreateAtaIdempotentIx,
  buildFoldInstructions,
  buildSetComputeUnitPriceIx,
  buildSystemTransferIx,
  bytesToBase64,
  bytesToHex,
  clearSenderBearerScanCache,
  clearVerifiedLedgerPageCache,
  compileLegacyMessage,
  compileV1Message,
  computeSpendCtx,
  computeTicketOpenCtx,
  computeToken2022TransferFee,
  createEd25519Signer,
  createOperationId,
  createPaymentReceipt,
  createSenderBearerClaimLink,
  ctPagePda,
  decodeCompactAddress,
  decodeFullAddress,
  decryptVaultBackup,
  MAX_VAULT_BACKUP_BYTES,
  defiTicketPda,
  deriveDefiEphemeralRandom,
  deriveNativeSolAssetId,
  digestEqual,
  digestToBytes,
  discoverOpenDefiEscrows,
  discoverSpendingCards,
  encodeDefiRecBundle,
  encodeTxViewKey,
  encryptVaultBackup,
  escrowAuthPda,
  extractBearerLinkFromUrl,
  extractTxViewKeyFromUrl,
  fetchBounded,
  findAsset,
  formatTokenAmount,
  generateEd25519Signer,
  hashNullifier,
  hexToBytes,
  inspectBearerClaimLink,
  ixCardPay,
  ixCardReclaim,
  ixCardSweepClosed,
  ixFinishResumableSpend,
  ixInitCiphertextPage,
  ixInitCompactMemoPage,
  ixInitLeafPage,
  ixInitSpendingCard,
  ixOpenDefiEscrow,
  ixRegisterAssetVault,
  ixRegisterStealthDir,
  ixRevokeStealthDir,
  ixSettleDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  ixDepositMasp,
  ixWriteProofChunk,
  leafPagePda,
  lookupReceivingKeys,
  maspPoolPda,
  parseMaspPool,
  memoPagePda,
  nfPagePda,
  normalizeInvRef,
  parseBoundedJson,
  parseCardState,
  parseMintAccountData,
  planProofChunks,
  proofBufPda,
  proofStatePda,
  scanSenderBearerLinks,
  pubkeyBytes,
  randomCardNumber,
  receiveStealthXwing,
  ReceivingKeysError,
  sendFirstContact,
  sealBearerFundingMemo,
  sealSelfBackupRandom,
  selectSpendableNotes,
  serializeLegacyTransaction,
  serializeV1Transaction,
  shortMintLabel,
  vaultAuthPda,
  type AssetIdKb,
  type BearerClaimLinkInspection,
  type ContactChannel,
  type DigestKb,
  type DiscoveredSpendingCard,
  type GatewayEnsureAtaSpec,
  type GatewayInfo,
  type ProofSuiteId,
  type Ed25519Signer,
  type NoteSelectionResult,
  type RecoveredNote,
  type SolanaInstruction,
  type SolanaRpcClient,
  type SwapQuoteCandidate,
} from "@audren-xyz/sdk";
import {
  advanceDirectBurnerPreBroadcast,
  directBurnerIsQuiet,
  directPaymentLock,
  createDirectBurnerRecord,
  DIRECT_BURNER_LOCK_NAME,
  isWalletPromptUserRejection,
  loadNormalizedDirectBurner,
  mergeDirectBurnerPostBroadcast,
  readDirectBurner,
  recoverDirectBurner,
  removeDirectBurnerIfMatches,
  reviveKeptDirectBurner,
  safelyClearEmptyDirectBurner,
  withDirectBurnerLock,
  type ClearEmptyOutcome,
  type PendingDirectBurnerState,
  type PersistedDirectBurner,
} from "@/lib/direct-recovery";
import {
  PENDING_DEFI_TICKETS_KEY,
  SAVED_BEARER_LINKS_KEY,
  canReuseWithdrawalPreview,
  computeDirectSelfPayFundingLamports,
  computeMaxSpendableWithFee,
  evaluateCardTapEligibility,
  exportCardTapFloors,
  feeBasisLabel,
  firstSolPaymentRefusal,
  formatTransferFeeKey,
  formatWithdrawalNotesKey,
  isSendQuoteReusable,
  lamportsPerByteFromRent1024,
  claimLinkIsFunded,
  hiddenClaimLinkText,
  loadBearerLinks,
  loadPendingDefiTickets,
  markCardLocalCreated,
  mergeBearerLinkLists,
  mergeRestoredBearerLinksLocked,
  mutateBearerLinksLocked,
  parseStrictWebAmount,
  planScopedBackupContactsRestore,
  readWalletRestoreGeneration,
  refreshPendingDefiTicketLocked,
  removePendingDefiTicketLocked,
  reserveCardTapFloor,
  reserveNextBearerLinkIndexLocked,
  restoreCardTapFloorsLocked,
  selectAtomicOrSplitReclaimPlan,
  startWalletRestore,
  newImtShardsOf,
  quotedNotes,
  shownQuote,
  quotePreview,
  vaultQuoteRequest,
  resolveMergeFeeQuote,
  resolveSpendFeeQuote,
  withdrawalAmounts,
  resolveWithdrawalPlan,
  NOTES_CREATED,
  upsertBearerLinkStrictLocked,
  upsertPendingDefiTicketLocked,
  verifySendFeeConfirmation,
  verifyWithdrawalExecutionPlan,
  walletRestoreGenLockName,
  type CardTapEligibility,
  type PendingDefiTicketRecord,
  type ResolvedWithdrawalPlan,
  type SavedBearerLinkRecord,
  type NotesCreated,
  type SendFeePreviewRecord,
  type WithdrawalPreviewContext,
  type WithdrawalQuoteInfo,
  gatewayAmount,
} from "@/lib/withdrawal-plan";
import { largestTwoNotes, largestTwoTotal, selectionOf } from "@/lib/note-quotes";
import { CopyableId } from "@/components/CopyableId";
import { SiteHeader } from "@/components/SiteHeader";
import { appHref, exampleRoute, sampleHref } from "@/lib/payment-example";
import { BalancePreview } from "@/components/demo/BalancePreview";
import { balancePreviewFor } from "@/lib/balance-example";
import { SiteFooter } from "@/components/SiteFooter";
import { DemoPrivacyLens, type PerspectiveLens } from "@/components/DemoPrivacyLens";
import { selectTabWithKey } from "@/components/tabKeys";
import { AUDREN, shortHash } from "@/lib/protocol";
import {
  NATIVE_SOL_ASSET_KEY,
  MintAdditions,
  assetsByNoteId,
  assetsForWallet,
  knowsLess,
  assetIdOf,
  assetRef,
  type AssetSnapshot,
  discoverDynamicAssets,
  readIssuerFee,
  type IssuerFee,
  selectedAsset,
  tokenLabel,
  type DiscoveredAsset,
} from "@/lib/asset-discovery";
import { ReceiptTransactions, type DirectReturn } from "./demo/ReceiptTransactions";
import { solscanAccountUrl } from "@/lib/explorer";
import {
  GatewayMismatchError,
  checkGatewayUrl,
  explainOperationError,
  hasFinalText,
  gatewayReported,
  linkedGatewayPrompt,
  resolveActiveGateway,
} from "@/lib/gateway-url";
import { NetworkRpcClient } from "@/lib/network-check";
import { readDirectoryState, shortAddressWorks, signDirectoryEntry, type DirectoryState } from "@/lib/receiving-keys";
import { runCardDemoTap, type CardDemoResult, type DemoCard } from "@/lib/card-demo";
import { cardIdentityKey, cardName, deriveCardMeta, describesCard, shownCard, type CardIdentity, type DerivedCardMeta } from "@/lib/card-keys";
import { CARD_LOAD_PREPARATION_SLOTS, cardForLoad, readOpenCard, tokenCardBalance } from "@/lib/card-safety";
import { exportKnownCards, loadKnownCards, rememberCards, restoreKnownCards, solOnClosedCards, type ClosedCardSol, type KnownCard } from "@/lib/closed-cards";
import { findPaymentTransaction } from "@/lib/payment-transaction";
import { cardLoadMessage, readArrivedAmount, shieldMessage, withdrawalMessage } from "@/lib/arrived-amount";
import { accountSwitchRefusal, CARD_CHANGED, isReviewedCard, isReviewedNote, scopeOf, type ReviewedCard } from "@/lib/operation-scope";
import { handOutRefusal, restoredSeedMessage, unsavedSeedRefusal } from "@/lib/seed-gate";
import { PASSPHRASE_LIMIT_NOTE } from "@/lib/sealed-storage";
import { networkStatement } from "@/lib/network-label";
import { SwapRouteFailure, awaitSwapResult, closedSwapText, planFailure, priceImpactText, returnedText, routeCredit, swapDestinationRefusal, swapQuoteExpired, swapEndedSince, swapNoticeText, swapResult, swapRouteRequest, type SwapResult } from "@/lib/swap-check";
import { shieldNote } from "@/lib/shield-note";
import { addContactSalts, contactSalts, contactsKey, firstContactMails, loadContactSalts, loadContacts, restoreContacts, usableChannel, type ResolvedRecipient } from "@/lib/contact-channels";
import { claimLinkText, lookInLedger, readClaimLink, watchClaimLink, type ClaimLinkLook } from "@/lib/claim-link-check";
import { damagedListNotices, dismissDamagedList } from "@/lib/damaged-lists";
import { RECEIVED_NOTICE_ID, forgetReceivedRead, loadReceivedRead, markReceivedRead, receivedKey, receivedSince, receivedText, reviewReceived } from "@/lib/received";
import { forgottenClaimLinks, runFollowUps, type FollowUp } from "@/lib/follow-ups";
import { loadOutgoingReceipts, outgoingReceiptsKey, saveOutgoingReceipts, type SavedOutgoingReceiptRecord } from "@/lib/outgoing-records";
import {
  FeeApprovalSlot,
  GatewayFeeBlockedError,
  assertGatewayFeeAllowed,
  canApproveFee,
  WalletGateway,
  describeRejectedFee,
  previewFeeWarning,
  type FeeAsset,
  type RejectedGatewayFee,
} from "@/lib/gateway-fee";
import { currentVaultRead, nextVaultRead, type VaultRead } from "@/lib/vault-read";
import { continueVaultScan, markLookedUp, readVaultNotes, spentVaultNotes, unfinishedScanHint, SWAP_LOOKUP_RETRIES, SWAP_LOOKUP_RETRY_MS, swapLookupNotices, vaultScanNotices, type VaultNotes } from "@/lib/vault-scan";
import { STALE_LEDGER_EXPLANATION, StaleLedgerError, resetLedgerFloor, syncLedgerAboveFloor } from "@/lib/ledger-floor";
import { MIN_VAULT_PASSPHRASE_LENGTH, VAULT_PASSPHRASE_KDF } from "@/lib/sealed-storage";
import type { ListStore } from "@/lib/stored-list";
import { walletEntryName, walletRecordStore, walletScopedStorage, type WalletStorage } from "@/lib/wallet-scope";
import { isCompletePayment, scheduleFeePreview } from "@/lib/fee-preview";
import { hasOriginWebLocks, holdLock, runExclusive, runIfFree } from "@/lib/named-lock";

function monotonicNowMs(): number {
  return typeof performance !== "undefined" ? performance.now() : Date.now();
}
import { standardSigner } from "@/lib/standard-wallet";
import { confirmSentTransaction, replaceCardInTwoSteps, sendSignedWalletTransaction, signatureFromSignedWire, signInTime, wireUsesBlockhash } from "@/lib/tx-signature";
import {
  InDoubtBlockError,
  NOTICE_NOT_STORED,
  PaymentNotCompletedError,
  RecordNotStoredError,
  SPENT_NOTE_ONLY_CAVEAT,
  announceOutcome,
  applyLedgerSnapshot,
  createSelfPayGate,
  settleSelfPaidSpend,
  describeEarlierAttemptLanded,
  TAP_COUNTER_ONLY_CAVEAT,
  discardInDoubtSpends,
  findUnjudgeableSpends,
  guardMessageIsCurrent,
  guardNewSpend,
  liveRecordIds,
  markNewsRead,
  paymentNotices,
  readCardView,
  readSpendEvidence,
  recordHex,
  recordLists,
  recordScope,
  relayAndSettleSpend,
  relayAndSettleTap,
  sendSpendThroughGateway,
  sendTapThroughGateway,
  spendIntentKey,
  spendRecordId,
  swapRecordId,
  unreadNewsIds,
  watchWallet,
  type EvidenceRpc,
  type InDoubtSpend,
  type SettlementDeps,
  type SettlingTx,
  type SpendHandOff,
} from "@/lib/settlement";
import { SLOT_SECONDS, createSlotClock, slotsToMinutes } from "@/lib/slot-clock";
import {
  changeVaultPassphrase,
  getRecordStore,
  getVaultStorage,
  guardedVaultWrite,
  hydrateSeedFromVault,
  openVaultStorage,
  resetVaultStorage,
  storeSeedInVault,
  unlockVaultStorage,
  vaultPassphraseSet,
  watchVaultEntry,
  watchVaultIdentity,
  type VaultStorageStatus,
} from "@/lib/vault-storage";
import {
  assetIdKey,
  buildAuditorVerifyUrl,
  getInjectedWallet,
  isDisplayableBalance,
  isValidSolanaPubkey,
  parseSeedHex,
  proveSpendInWorkerOrMain,
  randomBytes,
  sortAssetsForDisplay,
  type AppMode,
  type ClusterId,
  type SubmissionMode,
  type WalletTab,
} from "@/components/demo/demo-types";
import { DemoPermissionsView, type PermissionsSubView } from "@/components/demo/DemoPermissionsView";
import { DemoSandboxView } from "@/components/demo/DemoSandboxView";

const quoteMintForAsset = (asset: { isNativeSol?: boolean; mint: string }) =>
  asset.isNativeSol ? SYSTEM_PROGRAM_ID : asset.mint;
/** Slots without a payment after which anyone may close a Card, which pays its funds to its reclaim account: about a day. */
const CARD_INACTIVITY_SLOTS = 432_000n;
/** The terms of a new Card. Its funds can only go back to `owner`: directly, or to their token account. */
function newCardTerms(asset: DiscoveredAsset, owner: string, cluster: ClusterId): CardIdentity["terms"] {
  const isSol = Boolean(asset.isNativeSol);
  return {
    programId: AUDREN.programId,
    cluster,
    assetKind: isSol ? ASSET_KIND.NATIVE_SOL : asset.isToken2022 ? ASSET_KIND.TOKEN_2022 : ASSET_KIND.SPL_TOKEN,
    mintKey: isSol ? SYSTEM_PROGRAM_ID : asset.mint,
    reclaimDest: isSol ? owner : associatedTokenAddress(owner, asset.mint, asset.tokenProgram).address,
    inactivitySlots: CARD_INACTIVITY_SLOTS,
  };
}

// Only for input checks before submission. Editing a draft must never
// dismiss a payment outcome, its recovery instructions or a receipt.
class WalletDraftError extends Error {}

const ABOUT_EARLIER_ACTION = "This is about what you started before you changed this page.";

// Raised only inside the provider prompt, before any signature is returned.
class WalletRequestCanceled extends Error {
  readonly __audrenWalletPromptRejected = true;
  constructor(cause: unknown) {
    super("You canceled this wallet request. This transaction was not submitted.", { cause });
  }
}

/** Raised before the provider prompt, so nothing was signed and nothing was sent. */
class AccountSwitchedError extends WalletDraftError {
  readonly __audrenWalletPromptRejected = true;
}

const NO_SIGN_MESSAGE =
  "Your Solana wallet cannot sign messages, which this registration needs. Give senders your long audpq1… address instead: it always works and needs no registration.";
const WALLET_CANNOT_SIGN_V1 =
  "Your browser wallet could not sign this transaction: it needs Solana transaction version 1. Nothing was sent. Connect a wallet that signs version 1 transactions, or make a payment through a gateway.";
const WALLET_CANNOT_REGISTER =
  "Your Solana wallet cannot sign this registration: it needs Solana transaction version 1. Nothing was sent. Connect a wallet that signs version 1 transactions, or give senders your long audpq1… address, which needs no registration.";
/** For a wallet that signs and sends in one call: an error from it does not say whether it had already sent. */
const walletSendOutcomeUnknown = (err: unknown, needsV1: boolean) =>
  `Your browser wallet did not say whether it sent this transaction. Check the wallet's activity before you try again.${needsV1 ? " The transaction needs Solana transaction version 1, which not every wallet supports." : ""} The wallet reported: ${explainOperationError(err)}`;

const INPUT_STYLE = {
  padding: "9px 11px",
  border: "1px solid var(--rule)",
  borderRadius: 4,
  background: "var(--paper)",
  fontSize: 13.5,
  width: "100%",
} as const;

type WebSwapVenueId = "auto" | "jupiter" | "bloxroute" | "titan" | "dflow" | "okx";

interface WebSwapProvidersAvailability {
  jupiter: boolean;
  bloxroute: boolean;
  bloxrouteMode: "production" | "public-testing";
  titan: boolean;
  dflow: boolean;
  okx: boolean;
}

const DEFAULT_WEB_SWAP_PROVIDERS: WebSwapProvidersAvailability = {
  jupiter: true,
  bloxroute: true,
  bloxrouteMode: "public-testing",
  titan: false,
  dflow: false,
  okx: false,
};

function venueLabel(venue: string, avail?: WebSwapProvidersAvailability): string {
  if (venue === "auto") return "Auto (Best price)";
  if (venue === "jupiter") return "Jupiter";
  if (venue === "bloxroute") {
    return avail?.bloxrouteMode === "production" ? "bloXroute (Blox)" : "bloXroute (public testing)";
  }
  if (venue === "titan") return "Titan";
  if (venue === "dflow") return "DFlow";
  if (venue === "okx") return "OKX";
  return venue;
}

function activeAutoVenueNames(avail: WebSwapProvidersAvailability): string[] {
  const names: string[] = [];
  if (avail.jupiter) names.push("Jupiter");
  if (avail.bloxroute && avail.bloxrouteMode === "production") names.push("bloXroute");
  if (avail.titan) names.push("Titan");
  if (avail.dflow) names.push("DFlow");
  if (avail.okx) names.push("OKX");
  return names;
}

function buildWebSwapRouter(avail: WebSwapProvidersAvailability, allowBloxPublicTesting = false): AudrenSwapRouter {
  const enableBlox = avail.bloxroute && (avail.bloxrouteMode === "production" || allowBloxPublicTesting);
  return new AudrenSwapRouter(AUDREN.programId, {
    jupiter: { apiUrl: "/api/jupiter" },
    ...(enableBlox
      ? {
          bloxroute: {
            apiUrl: "/api/bloxroute",
            usePublicTestingEndpoint: avail.bloxrouteMode !== "production",
          },
        }
      : {}),
    ...(avail.titan ? { titan: { apiUrl: "/api/titan" } } : {}),
    ...(avail.dflow ? { dflow: { apiUrl: "/api/dflow" } } : {}),
    ...(avail.okx ? { okx: { apiUrl: "/api/okx" } } : {}),
  });
}

const NO_CARDS: DiscoveredSpendingCard[] = [];
const NO_KNOWN_CARDS: KnownCard[] = [];
const NO_CLOSED_CARD_SOL: ClosedCardSol[] = [];
const NO_WARNINGS: string[] = [];

/** How often the wallet looks whether the funds of an expired swap are back. */
const EXPIRED_SWAP_LOOK_MS = 45_000;

/** Takes a claim link out of the address bar: any, or only `link`. Whoever sees such a link can claim its funds. */
function clearClaimFragment(link?: string): void {
  if (link !== undefined && !holdsClaimLink(window.location.hash, link)) return;
  if (carriesClaimLink(window.location.hash)) window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
}

function currentTimestampMs(): number {
  return Date.now();
}

/**
 * How long a signed payment stays valid, in slots (`SLOT_SECONDS` each; `slotsToMinutes` gives the time).
 * The time starts before the proof is computed, which can take a minute on a slow device. A self-paid
 * proof and a swap are valid longer than a proof handed to a gateway, because they also wait for a wallet
 * approval and send several transactions before the one that settles. A Card tap needs no proof.
 */
const VALIDITY_SLOTS = { gatewayProof: 1_200n, selfPaidProof: 1_800n, cardTap: 600n, swapTicket: 1_800n } as const;
/** How long Solana keeps a verified 2-note proof ready to settle, unless the proof itself expires first. */
const PROOF_STATE_TTL_SLOTS = 600n;

/** What the wallet shows about its own payments. */
interface PaymentNotices {
  /** Ids of every payment that is still open. */
  live: string[];
  /** Those of them no page is settling right now. */
  open: Array<{ id: string; text: string }>;
  /** How others ended, until the user has read it. */
  news: Array<{ id: string; text: string }>;
}
const NOTICE_STYLE: React.CSSProperties = {
  padding: "12px 16px",
  borderRadius: 6,
  border: "1.5px solid #c97a16",
  background: "rgba(201, 122, 22, 0.08)",
  display: "flex",
  flexWrap: "wrap",
  justifyContent: "space-between",
  alignItems: "center",
  gap: 10,
  fontSize: 13,
};

const NO_NOTICES: PaymentNotices = { live: [], open: [], news: [] };

/** A payment Solana shows as made, for the form that started it. */
interface PaidSpend {
  /** Id of its stored outcome (see `showPaid`). */
  id: string;
  /** Its transactions, and the one a gateway only names (see `SpendSettlement`). */
  signatures: string[];
  namedByGateway?: string;
  /** False when Solana shows only that the notes were spent (`SPENT_NOTE_ONLY_CAVEAT`). */
  proven: boolean;
}

/** What `submitVaultSpend` reports back. Without `paid` the user was already told, by a notice or a message. */
interface VaultSpendResult {
  paid: PaidSpend | null;
  /** Whether what the form asked for is on its way or done, so that the form starts over. */
  sent: boolean;
}

const PAYMENT_RUNS_ELSEWHERE = "This payment is still running in another tab. What it does not use goes back to the wallet that paid it when it ends.";

/** A Direct Self-Pay temporary signer, recorded for recovery before any proof names it as its submitter. */
interface DirectBurnerSession {
  signer: ReturnType<typeof generateEd25519Signer>["signer"];
  nonce: bigint;
  bufferAddress: string;
  proofStateAddress?: string;
  record: PersistedDirectBurner;
  /** True once `executeDirectSelfPay` has taken the session; from then on that call owns its cleanup. */
  started: boolean;
  /** Lets go of the session's `directPaymentLock`. */
  release: () => void;
}

/** One transaction that a temporary signer sends after the payment itself has settled. */
interface SelfPayStep {
  instructions: SolanaInstruction[];
  computeUnitLimit: number;
  label?: string;
}
/** How often the wallet tries to cancel a swap that failed. Each try reads the ledger again. */
const UNDO_TRIES = 3;

/** Where a wallet's unresolved proofs and taps are recorded, and how Solana is read for them. */
function buildSettlementDeps(rpc: EvidenceRpc & Pick<SolanaRpcClient, "call">, cluster: ClusterId, walletId: string, onChange: () => void): SettlementDeps {
  return {
    onChange,
    storage: getRecordStore(),
    scope: recordScope(cluster, walletId),
    readEvidence: (entries) => readSpendEvidence(rpc, entries, { programId: AUDREN.programId, epoch: 0 }),
    // A Card's counter can only be read at the Card's own address.
    readCard: (cardAddress) => readCardView(rpc, cardAddress, AUDREN.programId),
    findTransaction: (signatures, terms) => findPaymentTransaction(rpc, AUDREN.programId, signatures, terms),
    // Record updates wait for a passphrase change to finish, and are refused in a tab whose vault key was replaced.
    withLock: (fn) => guardedVaultWrite(`audren-in-doubt:${recordScope(cluster, walletId)}`, fn),
  };
}

/** The storage view that holds one wallet's own records (see `lib/wallet-scope.ts`); `null` while no vault is open. */
function walletStorageFor(walletId: string): WalletStorage | null {
  const base = getVaultStorage();
  return base && walletId ? walletScopedStorage(base, walletId) : null;
}

let sharedCardTreeWorker: Worker | null = null;
let cardTreeReqId = 1;
const cardTreePending = new Map<
  number,
  { resolve: (v: DerivedCardMeta) => void; reject: (e: Error) => void }
>();

function deriveCardMetaOffThread(params: Parameters<typeof deriveCardMeta>[0]): Promise<DerivedCardMeta> {
  const runSync = () => deriveCardMeta(params);
  if (typeof window === "undefined" || typeof Worker === "undefined") {
    return Promise.resolve(runSync());
  }
  try {
    if (!sharedCardTreeWorker) {
      const w = new Worker(new URL("./demo/card-tree.worker.ts", import.meta.url), { type: "module" });
      w.onmessage = (ev: MessageEvent) => {
        const msg = ev.data;
        if (!msg || typeof msg.id !== "number") return;
        const slot = cardTreePending.get(msg.id);
        if (!slot) return;
        cardTreePending.delete(msg.id);
        if (msg.ok) {
          slot.resolve(msg.meta as DerivedCardMeta);
        } else {
          slot.reject(new Error(msg.error ?? "Card tree worker failed"));
        }
      };
      w.onerror = () => {
        if (sharedCardTreeWorker === w) sharedCardTreeWorker = null;
        try { w.terminate(); } catch { /* ignore */ }
        for (const [id, slot] of Array.from(cardTreePending.entries())) {
          cardTreePending.delete(id);
          slot.reject(new Error("Card tree worker failed"));
        }
      };
      sharedCardTreeWorker = w;
    }
    const id = cardTreeReqId++;
    const masterSeed = params.masterSeed.slice();
    return new Promise<DerivedCardMeta>((resolve, reject) => {
      cardTreePending.set(id, { resolve, reject });
      try {
        sharedCardTreeWorker!.postMessage(
          { id, masterSeed, cardNumber: params.cardNumber, terms: params.terms },
          [masterSeed.buffer],
        );
      } catch {
        cardTreePending.delete(id);
        if (masterSeed.byteLength > 0) masterSeed.fill(0);
        resolve(runSync());
      }
    }).catch(() => runSync());
  } catch {
    return Promise.resolve(runSync());
  }
}

function summarizeBearerLinkAmount(
  item: {
    unspentNotes: ReadonlyArray<{ assetId: AssetIdKb; amount: bigint }>;
    allNotes: ReadonlyArray<{ assetId: AssetIdKb; amount: bigint }>;
  },
  assets: readonly DiscoveredAsset[],
): { amountLabel: string; symbol: string } {
  const sourceNotes = item.unspentNotes.length > 0 ? item.unspentNotes : item.allNotes;
  if (sourceNotes.length === 0) return { amountLabel: "0", symbol: "units" };
  const grouped = new Map<string, { assetId: AssetIdKb; total: bigint }>();
  for (const n of sourceNotes) {
    const k = `${n.assetId[0]}:${n.assetId[1]}`;
    const prev = grouped.get(k);
    if (prev) prev.total += n.amount;
    else grouped.set(k, { assetId: n.assetId, total: n.amount });
  }
  const parts = Array.from(grouped.values()).map(({ assetId, total }) => {
    const matched = assetsByNoteId(assets).get(assetId);
    return {
      amountLabel: matched ? formatBalance(total, matched.decimals) : total.toString(),
      symbol: matched ? tokenLabel(matched) : "units",
    };
  });
  if (parts.length === 1) return parts[0];
  return {
    amountLabel: parts.map((p) => `${p.amountLabel} ${p.symbol}`).join(" + "),
    symbol: "",
  };
}

/** Shown beside every fee line and submit control of a relayed action while a non-default gateway is in use. */
function ThirdPartyGatewayMarker({ host }: { host: string | null }) {
  if (!host) return null;
  return (
    <span
      role="note"
      style={{
        display: "inline-block",
        padding: "2px 7px",
        borderRadius: 4,
        border: "1px solid #c97a16",
        background: "rgba(201, 122, 22, 0.08)",
        color: "#9a5b0c",
        fontSize: 11.5,
        fontWeight: 600,
        fontFamily: "var(--font-mono)",
        maxWidth: "100%",
        overflowWrap: "anywhere",
        verticalAlign: "middle",
      }}
    >
      Third-party gateway: {host}
    </span>
  );
}

/** Warning beside a previewed fee that breaks the wallet's fee policy. */
function GatewayFeeWarning({ verdict, asset, payment }: {
  verdict: RejectedGatewayFee | null;
  asset: Pick<FeeAsset, "decimals" | "symbol">;
  payment?: { amount: bigint; fee: bigint };
}) {
  if (!verdict && (!payment || payment.amount <= 0n || payment.fee < payment.amount)) return null;
  return (
    <span
      role="alert"
      style={{
        display: "block",
        marginTop: 6,
        padding: "8px 10px",
        borderRadius: 4,
        border: "1px solid #c97a16",
        background: "rgba(201, 122, 22, 0.08)",
        color: "var(--ink)",
        fontSize: 12.5,
        lineHeight: 1.5,
      }}
    >
      {verdict ? (
        <>
          <strong>Unusual fee.</strong> {describeRejectedFee(verdict, asset).sentence}{" "}
          {canApproveFee(verdict) ? "The wallet will ask before paying it." : "The wallet will not pay it."}
        </>
      ) : (
        <><strong>The fee is at least as much as the payment.</strong> Check the total before continuing.</>
      )}
    </span>
  );
}

/** Relayed wallet actions that can be repeated after the user approves a fee. */
type RelayAction =
  | { kind: "send"; opts?: { bearerMode?: boolean; selfConsolidate?: boolean; amountOverride?: string } }
  | { kind: "claim" }
  | { kind: "cardFund" }
  | { kind: "cardPay" }
  | { kind: "exit" };

function relayActionLabel(action: RelayAction): string {
  switch (action.kind) {
    case "send": return action.opts?.selfConsolidate ? "Combine notes" : action.opts?.bearerMode ? "Create Claim Link" : "Private Send";
    case "claim": return "Claim into Vault";
    case "cardFund": return "Load Card";
    case "cardPay": return "Pay from Card";
    case "exit": return "Withdraw";
  }
}

const CARDS_NOT_LOOKED_UP = "Your Cards could not be looked up on Solana, so Cards can be missing here or show an old balance. The funds on them are safe.";

/** What did not happen when an action stopped before anything left the browser. */
function relayActionUndone(action: RelayAction): string {
  switch (action.kind) {
    case "send": return action.opts?.selfConsolidate ? "The notes were not combined." : action.opts?.bearerMode ? "No claim link was made." : "The payment was not sent.";
    case "claim": return "Nothing was claimed.";
    case "cardFund": return "The Card was not loaded.";
    case "cardPay": return "The payment was not sent.";
    case "exit": return "Nothing was withdrawn.";
  }
}

function labelForMint(assets: readonly DiscoveredAsset[], mint: string): string {
  const found = assets.find((a) => !a.isNativeSol && a.mint === mint);
  return found ? tokenLabel(found) : shortMintLabel(mint);
}

function noteNullifier(note: RecoveredNote, ownerNk: DigestKb): Uint8Array {
  return note.nullifierBytes ?? digestToBytes(hashNullifier(note.ephemNk ?? ownerNk, note.rho, note.globalPos));
}

function humanizeWithdrawalRoute(route: ResolvedWithdrawalPlan["route"]): string {
  if (route === "insufficient_balance") return "Insufficient shielded balance";
  if (route === "consolidate_first") return "Combine notes first (3+ small notes)";
  if (route === "blocked") return "Temporarily paused by governance";
  if (route === "partial_spend_payout") return "Partial Withdrawal (private change kept in Vault)";
  return "Full Exit";
}

export function DemoExperience() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const sandboxHref = sampleHref(exampleRoute(searchParams.get("sampleFee")));
  // Derive workspace mode directly from URL searchParams (zero flash on ?mode=sandbox or ?mode=permissions,
  // and instant switching whenever SiteHeader <Link> navigates between /demo/ and /demo/?mode=permissions!).
  const [hydrated, setHydrated] = useState(false);
  const urlModeParam = searchParams.get("mode");
  const urlTabParam = searchParams.get("tab");
  const urlClusterParam = searchParams.get("cluster");
  const urlGatewayParam = searchParams.get("gateway");

  const mode: AppMode = useMemo(() => {
    if (urlModeParam === "sandbox" || urlModeParam === "permissions" || urlModeParam === "wallet") {
      return urlModeParam;
    }
    return "wallet";
  }, [urlModeParam]);

  const [walletTabOverride, setWalletTabOverride] = useState<WalletTab | null>(null);
  const urlDefaultTab: WalletTab =
    urlTabParam === "deposit" ||
    urlTabParam === "send" ||
    urlTabParam === "links" ||
    urlTabParam === "card" ||
    urlTabParam === "defi" ||
    urlTabParam === "exit"
      ? urlTabParam
      : "deposit";
  const walletTab: WalletTab = walletTabOverride ?? urlDefaultTab;
  const requestedCluster: ClusterId = urlClusterParam === "devnet" ? "devnet" : "mainnet-beta";
  const [cluster, setActiveCluster] = useState<ClusterId>(requestedCluster);
  const activeClusterRef = useRef<ClusterId>(cluster);
  const cardRefreshSeqRef = useRef(0);
  const maxResolveSeqRef = useRef(0);
  const [checkingShieldMax, setCheckingShieldMax] = useState(false);
  const [spendMax, setSpendMax] = useState<{ error?: string } | null>(null);
  const checkingSpendMax = spendMax !== null && !spendMax.error;
  const [seedRestoreNonce, setSeedRestoreNonce] = useState(0);
  const [submissionMode, setSubmissionMode] = useState<SubmissionMode>("gateway");
  // `customGatewayDraft` is what the field shows; `customGatewayUrl` is the last address applied from it and
  // always passed `checkGatewayUrl`. A custom gateway is in use only while the field still shows that address.
  const [customGatewayDraft, setCustomGatewayDraft] = useState("");
  const [customGatewayUrl, setCustomGatewayUrl] = useState("");
  const [dismissedGatewayParam, setDismissedGatewayParam] = useState<string | null>(null);
  const customGatewayDraftCheck = useMemo(() => checkGatewayUrl(customGatewayDraft), [customGatewayDraft]);
  const defaultGatewayUrl = cluster === "devnet" ? AUDREN.devnetGatewayUrl : AUDREN.mainnetGatewayUrl;
  const linkedGateway = useMemo(
    () => linkedGatewayPrompt(urlGatewayParam, dismissedGatewayParam, defaultGatewayUrl),
    [urlGatewayParam, dismissedGatewayParam, defaultGatewayUrl],
  );
  const pendingLinkedGateway = linkedGateway.kind === "confirm" ? linkedGateway : null;
  const rejectedLinkedGatewayReason = linkedGateway.kind === "rejected" ? linkedGateway.reason : null;
  function dismissLinkedGateway() {
    if (urlGatewayParam) setDismissedGatewayParam(urlGatewayParam);
  }
  function applyCustomGatewayDraft() {
    if (customGatewayDraftCheck.ok) setCustomGatewayUrl(customGatewayDraftCheck.baseUrl);
  }
  // One fee above the wallet's policy that the user chose to pay, for one action. Memory only.
  const feeApprovals = useRef(new FeeApprovalSlot());
  const [staleLedgerSeen, setStaleLedgerSeen] = useState(false);
  const [vaultPassphraseInput, setVaultPassphraseInput] = useState("");
  const [vaultPassphraseCurrent, setVaultPassphraseCurrent] = useState("");
  const [vaultPassphraseNotice, setVaultPassphraseNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const [vaultPassphraseOn, setVaultPassphraseOn] = useState(false);
  const [vaultPassphraseBusy, setVaultPassphraseBusy] = useState(false);
  const [feeBlock, setFeeBlock] = useState<{ error: GatewayFeeBlockedError; action: RelayAction } | null>(null);
  // Recorded payments whose reference point lies beyond what the pool now shows: no read can settle them.
  const [unjudgeable, setUnjudgeable] = useState<InDoubtSpend[]>([]);
  const [syncSlow, setSyncSlow] = useState(false);
  const [vaultStorageStatus, setVaultStorageStatus] = useState<VaultStorageStatus | "opening">("opening");
  const [lens, setLens] = useState<PerspectiveLens>("owner");
  const modeResolved = hydrated;
  const previousMode = useRef(mode);

  // Next preserves scroll when just the query changes. A sandbox visitor opening
  // the live wallet must land above the backup warning and cluster selector.
  useEffect(() => {
    const openingWallet = previousMode.current === "sandbox" && mode === "wallet";
    previousMode.current = mode;
    if (!openingWallet || urlTabParam) return;
    window.scrollTo(0, 0);
    if (document.activeElement?.getAttribute("role") !== "tab") {
      document.getElementById("workspace-title")?.focus({ preventScroll: true });
    }
  }, [mode, urlTabParam]);

  // Seed & Wallet
  const [seedHex, setSeedHex] = useState<string>("");
  const [seedPersisted, setSeedPersisted] = useState<boolean>(true);
  const [showSeedTools, setShowSeedTools] = useState(false);
  const [importSeedInput, setImportSeedInput] = useState("");
  const [confirmOverwriteSeed, setConfirmOverwriteSeed] = useState<"seed" | "backup" | null>(null);
  const [pendingBackupFile, setPendingBackupFile] = useState<File | null>(null);
  const [backupPassword, setBackupPassword] = useState("");
  const [backupError, setBackupError] = useState<string | null>(null);
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const importFile = useRef<HTMLInputElement>(null);
  const restorePrompt = useRef<HTMLDivElement>(null);
  const backupStatus = useRef<HTMLDivElement>(null);
  const passphraseStatus = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    const message = backupError ? backupStatus.current : vaultPassphraseNotice ? passphraseStatus.current : null;
    if (!message) return;
    const { top, bottom } = message.getBoundingClientRect();
    if (top < 68 || bottom > window.innerHeight) message.scrollIntoView({ block: "center" });
  }, [backupError, vaultPassphraseNotice]);
  const passphraseTooShort = vaultPassphraseInput.normalize("NFKC").length < MIN_VAULT_PASSPHRASE_LENGTH;
  const passphraseMismatch = confirmPassphrase !== vaultPassphraseInput;
  useEffect(() => {
    if (!confirmOverwriteSeed) return;
    const row = restorePrompt.current;
    if (!row) return;
    row.focus({ preventScroll: true });
    row.scrollIntoView({ block: "nearest" });
  }, [confirmOverwriteSeed, pendingBackupFile]);

  // Connected Solana Extension Wallet (Phantom / Solflare)
  const [connectedPubkey, setConnectedPubkey] = useState<string | null>(null);
  const [walletLabel, setWalletLabel] = useState<string | null>(null);

  // Synced On-Chain State
  const syncSeqRef = useRef(0);
  const [vaultRead, setVaultRead] = useState<VaultRead | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [outgoingReceipts, setOutgoingReceipts] = useState<SavedOutgoingReceiptRecord[]>([]);
  const [permissionsSubViewOverride, setPermissionsSubViewOverride] = useState<PermissionsSubView | null>(null);
  const [auditorDraftInput, setAuditorDraftInput] = useState<string>("");
  const [auditorDraftRecipient, setAuditorDraftRecipient] = useState<string>("");
  const [auditorAutoVerifyNonce, setAuditorAutoVerifyNonce] = useState<number>(0);
  const lastConsumedVerifyHashRef = useRef<string>("");
  // The seed this tab loaded from storage, to notice when another tab stores a different one.
  const loadedSeedRef = useRef<string | null>(null);
  // Set by a backup restore that could only place a wallet's records in memory (no vault to store them in).
  const loadedWalletRef = useRef("");
  const [assetSnapshot, setAssetSnapshot] = useState<AssetSnapshot>({ cluster, owner: null, assets: [] });
  const balancesPending = assetSnapshot.owner !== connectedPubkey;
  const discoveredAssets = useMemo(() => assetsForWallet(assetSnapshot, connectedPubkey), [assetSnapshot, connectedPubkey]);
  const [customMints, setCustomMints] = useState<string[]>([]);
  // A payment may finish through a callback created before a token was added.
  // Read the current list when its refresh starts, then keep that list for the whole read.
  const discoveryRef = useRef({ customMints, assetSnapshot });
  useLayoutEffect(() => {
    discoveryRef.current = { customMints, assetSnapshot };
  }, [customMints, assetSnapshot]);
  const mintSelectionSeq = useRef(0);
  const [mintAdditions] = useState(() => new MintAdditions());
  useEffect(() => () => mintAdditions.reset(), [mintAdditions]);
  const [showEmptyAssets, setShowEmptyAssets] = useState(false);
  const [assetFilterQuery, setAssetFilterQuery] = useState("");
  // Contact Channels
  const [contactBook, setContactBook] = useState<ContactChannelBook>(() => new ContactChannelBook());

  // Active Asset & Form Inputs (keyed by distinct assetKey so Native SOL & SPL WSOL never collide!)
  const [selectedAssetKey, setSelectedAssetKey] = useState<string>(NATIVE_SOL_ASSET_KEY);
  const [manageBalance, setManageBalance] = useState(false);
  const [sendFeePreview, setSendFeePreview] = useState<SendFeePreviewRecord | null>(null);

  // Claim Links (First-Class Tab: Create / Redeem / Saved)
  const [linkCreateFeePreview, setLinkCreateFeePreview] = useState<SendFeePreviewRecord | null>(null);
  const [claimQuoteAttempt, setClaimQuoteAttempt] = useState(0);
  const [savedBearerLinks, setSavedBearerLinks] = useState<SavedBearerLinkRecord[]>([]);
  const [showArchivedLinks, setShowArchivedLinks] = useState(false);
  const [confirmRemoveLink, setConfirmRemoveLink] = useState<string | null>(null);
  const [claimLinkInput, setClaimLinkInput] = useState("");

  // Spending Card State
  /** The number the next new Card gets. It is random, so no Card needs to be looked up before another is opened. */
  const [newCardNumber, setNewCardNumber] = useState(randomCardNumber);
  const [cardAssetKey, setCardAssetKey] = useState<string>(NATIVE_SOL_ASSET_KEY);
  const [cardFundFeePreview, setCardFundFeePreview] = useState<SendFeePreviewRecord | null>(null);
  const [cardPayFeePreview, setCardPayFeePreview] = useState<SendFeePreviewRecord | null>(null);
  const verifiedCardMetaRef = useRef<Map<string, DerivedCardMeta>>(new Map());

  // Private DeFi State (Multi-Aggregator Swap + Yield/Lending + Custom Program + Multi-Ticket Recovery Journal)
  const [defiSubView, setDefiSubView] = useState<"swap" | "vaults" | "custom">("swap");
  const [swapVenue, setSwapVenue] = useState<WebSwapVenueId>("auto");
  /** Aggregators whose route just failed. "Auto" leaves them out until the person asks for them again. */
  const [failedAggregators, setFailedAggregators] = useState<string[]>([]);
  const [swapProviders, setSwapProviders] = useState<WebSwapProvidersAvailability>(DEFAULT_WEB_SWAP_PROVIDERS);
  const [swapSlippageBps, setSwapSlippageBps] = useState("100");
  const swapQuoteSeqRef = useRef(0);
  const [swapQuoteError, setSwapQuoteError] = useState<string | null>(null);
  function invalidateSwapQuote() {
    swapQuoteSeqRef.current += 1;
    setQuotingSwap(false);
    setSwapQuoteError(null);
    setSwapQuote(null);
  }
  const [swapQuote, setSwapQuote] = useState<{
    requestedVenue: WebSwapVenueId;
    provider: string;
    candidates: SwapQuoteCandidate[];
    inAssetKey: string;
    outAssetKey: string;
    cluster: ClusterId;
    slippageBps: number;
    inAmount: bigint;
    inT22Fee: bigint;
    outAmount: bigint;
    grossOutAmount: bigint;
    outT22Fee: bigint;
    minOut: bigint;
    priceImpactPct: unknown;
    quotedAtMs: number;
  } | null>(null);
  const [quotingSwap, setQuotingSwap] = useState(false);
  const [pendingDefiTickets, setPendingDefiTickets] = useState<PendingDefiTicketRecord[]>([]);

  // Withdraw / Exit State
  const [exitRecipient, setExitRecipient] = useState("");
  const exitRecipientManualRef = useRef(false);
  const [exitPreviewError, setExitPreviewError] = useState<string | null>(null);
  const [exitQuoteAttempt, setExitQuoteAttempt] = useState(0);
  const [exitPreview, setExitPreview] = useState<ResolvedWithdrawalPlan | null>(null);
  const [exitPreviewCtx, setExitPreviewCtx] = useState<(WithdrawalPreviewContext & { assetKey: string; plan: ResolvedWithdrawalPlan }) | null>(null);

  // Operation Feedback
  const [operationBusy, setOpBusy] = useState<string | null>(null);
  const [restoring, setRestoring] = useState(false);
  const opBusy = restoring ? "Restoring your Vault…" : vaultPassphraseBusy ? "Updating your Vault…" : operationBusy;

  const [connectError, setConnectError] = useState<string | null>(null);
  const [opError, setOpError] = useState<string | null>(null);
  const draftNotice = useRef<string | null>(null);
  /** Counts every change of what the person entered or selected. */
  const walletDraftRevision = useRef(0);
  /** The count when the running operation started, `null` while none runs. */
  const operationStartedAt = useRef<number | null>(null);
  /** Whether the running operation has its answer about a payment: a later error is not about that payment. */
  const spendSettled = useRef(false);
  /** Whether the page shows something else by now than what the running operation was started for. */
  const pageMovedOn = () => operationStartedAt.current !== null && operationStartedAt.current !== walletDraftRevision.current;
  function showDraftError(message: string) {
    const text = pageMovedOn() ? `${ABOUT_EARLIER_ACTION} ${message}` : message;
    draftNotice.current = text;
    setOpError(text);
  }
  /** Counts the operations that ended in a notice, to bring the notices into view. */
  const [noticesToShow, setNoticesToShow] = useState(0);
  const noticesArea = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (noticesToShow > 0) noticesArea.current?.scrollIntoView({ block: "center" });
  }, [noticesToShow]);
  const [opSuccess, setOpSuccess] = useState<{
    title: string;
    /** Transactions Solana shows as landed (read through the wallet's RPC, or broadcast by the wallet itself). */
    signatures: string[];
    /** The transaction a gateway names for a payment that Solana shows as made. */
    namedByGateway?: string;
    detail?: string;
    txViewKey?: string;
    claimLinkUrl?: string;
  } | null>(null);

  // Direct Self-Pay Pending Burner Recovery
  const [directReturn, setDirectReturn] = useState<DirectReturn | null>(null);

  // On a phone the button that started a payment may be a full screen below
  // the result. Reveal the first status without scrolling on every progress tick.
  const operationBanner = useRef<HTMLDivElement>(null);
  // The first progress update can replace an old receipt without hiding the banner.
  const feedbackPhase = mode !== "wallet" ? null : operationBusy ? "busy" : feeBlock ? "fee" : opError ? "error" : opSuccess ? "success" : null;
  useEffect(() => {
    if (!feedbackPhase) return;
    const banner = operationBanner.current;
    const action = document.activeElement;
    if (!banner || action?.matches("input:enabled, textarea:enabled, select:enabled")) return;
    const { top, bottom } = banner.getBoundingClientRect();
    if (top < 64 || bottom > window.innerHeight) banner.scrollIntoView({ block: "start" });
  }, [feedbackPhase]);

  function selectWalletTab(next: WalletTab) {
    setWalletTabOverride(next);
    setFeeBlock(null);
    setOpError(null);
    const params = new URLSearchParams(searchParams.toString());
    params.delete("mode");
    if (next === "deposit") params.delete("tab");
    else params.set("tab", next);
    const qs = params.toString();
    router.replace(qs ? `/demo/?${qs}` : "/demo/", { scroll: false });
  }

  const resetWalletScopedState = useCallback((opts?: { clearDiscoveredAssets?: boolean }) => {
    mintSelectionSeq.current++;
    mintAdditions.reset();
    syncSeqRef.current++;
    swapQuoteSeqRef.current++;
    cardRefreshSeqRef.current++;
    maxResolveSeqRef.current++;
    setSyncing(false);
    setQuotingSwap(false);
    setSwapQuoteError(null);
    setSwapQuote(null);
    setVaultRead(null);
    if (opts?.clearDiscoveredAssets) setAssetSnapshot({ cluster: activeClusterRef.current, owner: null, assets: [] });
    setPendingDefiTickets([]);
    verifiedCardMetaRef.current.clear();
    clearVerifiedLedgerPageCache();
    clearSenderBearerScanCache();
    setSendFeePreview(null);
    setLinkCreateFeePreview(null);
    setCardFundFeePreview(null);
    setCardPayFeePreview(null);
    setExitPreview(null);
    setExitPreviewCtx(null);
    setSyncError(null);
    setOpError(null);
    setOpSuccess(null);
    setFeeBlock(null);
    feeApprovals.current = new FeeApprovalSlot();
    setUnjudgeable([]);
  }, [mintAdditions]);

  function setCluster(next: ClusterId) {
    if (next === cluster || opBusy) return;
    const params = new URLSearchParams(searchParams.toString());
    if (next === "mainnet-beta") params.delete("cluster");
    else params.set("cluster", next);
    const qs = params.toString();
    router.replace(qs ? `/demo/?${qs}` : "/demo/", { scroll: false });
  }

  // A deep link or Back changes the network just like the network buttons.
  // Keep the old label and data together until the new workspace is ready to reset.
  useLayoutEffect(() => {
    if (opBusy || requestedCluster === cluster) return;
    let cancelled = false;
    queueMicrotask(() => {
      if (cancelled) return;
      activeClusterRef.current = requestedCluster;
      resetWalletScopedState({ clearDiscoveredAssets: true });
      setActiveCluster(requestedCluster);
      setSelectedAssetKey(NATIVE_SOL_ASSET_KEY);
      setCardAssetKey(NATIVE_SOL_ASSET_KEY);
      setExitRecipient(connectedPubkey ?? "");
      exitRecipientManualRef.current = false;
      setContactBook(new ContactChannelBook());
      setOutgoingReceipts([]);
      setSavedBearerLinks([]);
      setAssetFilterQuery("");
      setCustomMints([]);
      setCustomGatewayDraft("");
      setCustomGatewayUrl("");
    });
    return () => { cancelled = true; };
  }, [cluster, requestedCluster, opBusy, connectedPubkey, resetWalletScopedState]);
  // Strictly Isolated Sandbox Card Demo State (NEVER touches production Card keys or localStorage!)
  const demoCardRef = useRef<DemoCard | null>(null);
  const [cardDemoCount, setCardDemoCount] = useState(0);

  const urlViewParam = searchParams.get("view");
  const urlSampleParam = searchParams.get("sample");
  const defaultPermissionsSubView: PermissionsSubView =
    urlViewParam === "share" || urlViewParam === "verify" || urlViewParam === "balance"
      ? urlViewParam
      : urlSampleParam === "receipt"
        ? "verify"
        : "balance";
  const permissionsSubView: PermissionsSubView = permissionsSubViewOverride ?? defaultPermissionsSubView;
  // Both the standalone receipt checker and the guided balance proofs work
  // before opening a vault. Only the checker offers an optional vault lookup.
  const [loadVerifierVault, setLoadVerifierVault] = useState(false);
  const balancePreview = balancePreviewFor(mode, permissionsSubView, urlSampleParam, searchParams.get("preview"));
  const deferVault = Boolean(balancePreview) || (mode === "permissions" && permissionsSubView === "verify" &&
    !loadVerifierVault && vaultStorageStatus === "opening");

  // Clear manual tab/view override whenever URL params change externally
  const lastUrlTabRef = useRef<string | null>(`${urlModeParam ?? ""}|${urlTabParam ?? ""}|${urlViewParam ?? ""}|${urlSampleParam ?? ""}`);
  useEffect(() => {
    const sig = `${urlModeParam ?? ""}|${urlTabParam ?? ""}|${urlViewParam ?? ""}|${urlSampleParam ?? ""}`;
    if (lastUrlTabRef.current !== sig) {
      lastUrlTabRef.current = sig;
      queueMicrotask(() => {
        setWalletTabOverride(null);
        setPermissionsSubViewOverride(null);
      });
    }
  }, [urlModeParam, urlTabParam, urlViewParam, urlSampleParam]);

  /**
   * Loads the seed from the vault, or creates one (in memory only when no vault is available). Reading
   * and creating happen under the vault's cross-tab lock, so tabs opened together end with one seed.
   * Everything else a wallet stores is loaded per wallet, once the wallet is derived from this seed.
   */
  const hydrateWalletFromVault = useCallback(async () => {
    const seed = await hydrateSeedFromVault(() => bytesToHex(randomBytes(32)));
    loadedSeedRef.current = seed.persisted ? seed.seedHex : null;
    // The seed slot holds something that is not a readable seed. It is left as it is; the tab runs on a
    // temporary seed and says so, exactly as for sealed data that does not open.
    if (seed.unreadable) setVaultStorageStatus("locked");
    setSeedHex(seed.seedHex);
    setSeedPersisted(seed.persisted);
    setVaultPassphraseOn(vaultPassphraseSet());
  }, []);

  // Another tab replaced the vault key (a passphrase was set, changed or removed, or the vault was reset) or
  // the seed. This tab's wallet is then no longer the stored one, so the page loads again from storage.
  useEffect(
    () =>
      watchVaultIdentity({
        mode,
        target: deferVault || typeof window === "undefined" ? null : window,
        loadedSeedHex: () => loadedSeedRef.current,
        onReplaced: () => window.location.reload(),
      }),
    [mode, deferVault],
  );

  async function handleUnlockVault() {
    if (vaultPassphraseBusy || opBusy || !vaultPassphraseInput) return;
    setVaultPassphraseBusy(true);
    const result = await unlockVaultStorage(vaultPassphraseInput).catch(() => "unavailable");
    setVaultPassphraseBusy(false);
    if (result !== "opened") {
      setVaultPassphraseNotice({
        ok: false,
        text:
          result === "unavailable"
            ? "Couldn’t read this browser’s Vault. Try unlocking again."
            : result === "wrong_passphrase"
            ? "That passphrase does not open this Vault. Nothing was changed."
            : "The stored Vault data does not belong to the key this passphrase opens, so it was not opened and nothing was changed. Reload the page; if this stays, restore your recovery seed or backup under Seed & backup.",
      });
      return;
    }
    setVaultPassphraseInput("");
    setVaultPassphraseNotice(null);
    clearRestoreChoice();
    setBackupPassword("");
    setImportSeedInput("");
    setVaultStorageStatus("ready");
    await hydrateWalletFromVault();
  }

  /** Sets or changes the vault passphrase (`next` given) or removes it (`next` null). */
  async function handleChangeVaultPassphrase(next: string | null) {
    // Never while a payment is being prepared or sent, and no payment starts while the data is being sealed again.
    if (vaultPassphraseBusy || opBusy || (next !== null && (passphraseMismatch || passphraseTooShort))) return;
    clearRestoreChoice();
    setVaultPassphraseBusy(true);
    setVaultPassphraseNotice(null);
    let res: Awaited<ReturnType<typeof changeVaultPassphrase>>;
    try {
      res = await changeVaultPassphrase(next, vaultPassphraseOn ? vaultPassphraseCurrent : undefined);
    } finally {
      setVaultPassphraseBusy(false);
    }
    if (res.ok) {
      setVaultPassphraseInput("");
      setVaultPassphraseCurrent("");
      setConfirmPassphrase("");
      setVaultPassphraseOn(vaultPassphraseSet());
      setVaultPassphraseNotice({
        ok: true,
        text:
          next === null
            ? "Passphrase removed. The wallet data was sealed again under a new key, and this browser opens the Vault by itself again."
            : `Passphrase set. The wallet data was sealed again under a new key, so a key record saved before now opens nothing. ${PASSPHRASE_LIMIT_NOTE}`,
      });
      return;
    }
    setVaultPassphraseNotice({
      ok: false,
      text:
        res.reason === "wrong_passphrase"
          ? "The current passphrase is not correct. Nothing was changed."
          : res.reason === "too_short"
            ? `Use at least ${MIN_VAULT_PASSPHRASE_LENGTH} characters. Nothing was changed.`
            : res.reason === "changed_elsewhere"
              ? "Another tab changed this Vault's lock. Nothing was changed here. Reload this page and try again."
              : "This browser could not store the change. Nothing was changed.",
    });
  }

  // Mark hydrated immediately (Sandbox mode performs ZERO localStorage reads/writes and ZERO wallet-extension touches!)
  const walletInitDoneRef = useRef(false);
  useLayoutEffect(() => {
    let active = true;
    queueMicrotask(() => {
      if (!active) return;
      setHydrated(true);
      if (mode === "sandbox" || walletInitDoneRef.current) return;
      // Check URL #claim= or #verify= fragment (fragments never leave the browser! Consume each #verify= once)
      if (typeof window !== "undefined" && window.location.hash) {
        const foundVerify = extractTxViewKeyFromUrl(window.location.hash);
        if (foundVerify && lastConsumedVerifyHashRef.current !== foundVerify) {
          lastConsumedVerifyHashRef.current = foundVerify;
          setAuditorDraftInput(foundVerify);
          setAuditorDraftRecipient("");
          setAuditorAutoVerifyNonce((n) => n + 1);
          setPermissionsSubViewOverride("verify");
          if (mode !== "permissions") {
            const params = new URLSearchParams(window.location.search);
            params.set("mode", "permissions");
            params.set("view", "verify");
            params.delete("tab");
            router.replace(`/demo/?${params.toString()}#verify=${foundVerify}`, { scroll: false });
          }
        }
        const found = extractBearerLinkFromUrl(window.location.hash);
        if (carriesClaimLink(window.location.hash)) {
          setClaimLinkInput(found?.link ?? window.location.hash);
          setWalletTabOverride("links");
        }
      }

      if (deferVault) return;
      walletInitDoneRef.current = true;

      // Wallet state is read only through the sealed vault. Until it opens (and whenever it cannot), the wallet
      // has no seed on disk: a new seed lives in memory and deposits wait for a backup acknowledgement.
      void openVaultStorage().then((vault) => {
        setVaultStorageStatus(vault.status);
        // A vault locked with a passphrase holds the seed: nothing is loaded or created until it is unlocked.
        if (vault.status !== "passphrase_required") void hydrateWalletFromVault();
      });

      // Check if Phantom/Solflare is already eagerly authorized (or silently reconnect trusted session)
      const inj = getInjectedWallet();
      if (inj?.provider.publicKey) {
        const pk = inj.provider.publicKey.toBase58();
        setConnectedPubkey(pk);
        setWalletLabel(inj.name);
        setExitRecipient((prev) => prev || pk);
      } else if (inj?.provider.connect) {
        void inj.provider
          .connect({ onlyIfTrusted: true })
          .then((res) => {
            if (!active) return;
            const pk = res.publicKey.toBase58();
            setConnectedPubkey(pk);
            setWalletLabel(inj.name);
            setExitRecipient((prev) => prev || pk);
          })
          .catch(() => {
            // User has not pre-authorized this origin yet — stay disconnected until they click Connect
          });
      }
    });
    return () => {
      active = false;
    };
  }, [mode, router, hydrateWalletFromVault, deferVault]);

  // Listen for hashchange to capture #claim=audb1… and #verify=audtx1… links dynamically
  useEffect(() => {
    if (mode === "sandbox" || typeof window === "undefined") return;
    const onHash = () => {
      const foundVerify = extractTxViewKeyFromUrl(window.location.hash);
      if (foundVerify && lastConsumedVerifyHashRef.current !== foundVerify) {
        lastConsumedVerifyHashRef.current = foundVerify;
        setAuditorDraftInput(foundVerify);
        setAuditorDraftRecipient("");
        setAuditorAutoVerifyNonce((n) => n + 1);
        setPermissionsSubViewOverride("verify");
        if (mode !== "permissions") {
          const params = new URLSearchParams(window.location.search);
          params.set("mode", "permissions");
          params.set("view", "verify");
          params.delete("tab");
          router.replace(`/demo/?${params.toString()}#verify=${foundVerify}`, { scroll: false });
        }
      }
      const found = extractBearerLinkFromUrl(window.location.hash);
      if (carriesClaimLink(window.location.hash)) {
        setClaimLinkInput(found?.link ?? window.location.hash);
        setWalletTabOverride("links");
      }
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [mode, router]);

  // Reconcile extension account switching & disconnect events so connectedPubkey and auto-populated exitRecipient never go stale
  useEffect(() => {
    if (!hydrated || mode === "sandbox" || deferVault) return;
    const inj = getInjectedWallet();
    const provider = inj?.provider;
    if (!provider?.on) return;
    const applyProviderPubkey = (nextPk: string | null) => {
      setConnectedPubkey(nextPk);
      if (nextPk && inj) setWalletLabel(inj.name);
      if (!exitRecipientManualRef.current) {
        setExitRecipient(nextPk ?? "");
      }
    };
    const onAccountChanged = (nextKey: unknown) => {
      const nextPk =
        nextKey && typeof nextKey === "object" && typeof (nextKey as { toBase58?: () => string }).toBase58 === "function"
          ? (nextKey as { toBase58(): string }).toBase58()
          : provider.publicKey?.toBase58() ?? null;
      applyProviderPubkey(nextPk);
    };
    const onDisconnect = () => {
      applyProviderPubkey(null);
    };
    provider.on("accountChanged", onAccountChanged);
    provider.on("disconnect", onDisconnect);
    return () => {
      provider.off?.("accountChanged", onAccountChanged);
      provider.off?.("disconnect", onDisconnect);
      provider.removeListener?.("accountChanged", onAccountChanged);
      provider.removeListener?.("disconnect", onDisconnect);
    };
  }, [hydrated, mode, deferVault]);

  const wallet = useMemo(() => {
    if (!/^[0-9a-f]{64}$/i.test(seedHex)) return null;
    return AudrenWallet.fromSeed(hexToBytes(seedHex));
  }, [seedHex]);

  // Deep links arrive before the client-only workspace exists. Focus the requested
  // action once it mounts, without skipping any warnings above the workbench.
  useEffect(() => {
    if (!wallet || !modeResolved || mode !== "wallet" || !urlTabParam || window.location.hash !== "#actions") return;
    const action = document.getElementById(`wallet-tab-${urlDefaultTab}`);
    if (!action || document.querySelector('main [role="alert"]')) return;
    action.focus({ preventScroll: true });
    document.getElementById("actions")?.scrollIntoView({ block: "start" });
  }, [wallet, modeResolved, mode, urlTabParam, urlDefaultTab]);

  const rpcUrl = cluster === "devnet" ? "/api/rpc/devnet" : "/api/rpc/mainnet";
  // The slot clock remembers slots read from one RPC endpoint; a new endpoint starts a new history.
  const { rpc, slotClock } = useMemo(() => ({ rpc: new NetworkRpcClient(rpcUrl, cluster), slotClock: createSlotClock() }), [rpcUrl, cluster]);

  const activeGateway = useMemo(
    () =>
      resolveActiveGateway({
        route: submissionMode,
        customDraft: customGatewayDraft,
        customApplied: customGatewayUrl,
        defaultUrl: defaultGatewayUrl,
      }),
    [submissionMode, customGatewayDraft, customGatewayUrl, defaultGatewayUrl],
  );
  const activeGatewayUrl = activeGateway.url;
  const walletId = useMemo(() => (wallet ? bytesToHex(digestToBytes(wallet.ownerPk)) : ""), [wallet]);
  const { ledger, allVaultNotes, recoveredNotes, scan: vaultScan, lastSyncedAt } = useMemo(
    () => currentVaultRead(vaultRead, cluster, walletId), [vaultRead, cluster, walletId],
  );
  const walletStore = useCallback((): WalletStorage | null => walletStorageFor(walletId), [walletId]);
  /** This wallet's records also while no vault is open: they are then kept as long as this tab. */
  const walletRecords = useCallback((): ListStore => walletRecordStore(getRecordStore(), walletId), [walletId]);

  // Everything below belongs to a scope (see `lib/operation-scope.ts`). It disappears when the person moves to
  // another network, seed, Solana account, Card or claim link, and an answer that comes in after that is dropped.
  const [draftSession, setDraftSession] = useState({ address: connectedPubkey, revision: 0 });
  const session = nextWalletSession(draftSession, connectedPubkey);
  if (session !== draftSession) setDraftSession(session);
  /** That the user saved this seed. It says nothing about the next one. */
  const [seedBackupAck, setSeedBackupAck] = useScopedState<boolean>(scopeOf(walletId), false);
  const seedState = { persisted: seedPersisted, backedUp: seedBackupAck };
  const keysRefusal = handOutRefusal(seedState);
  const seedScope = scopeOf(cluster, walletId);
  /** Drafts: a first connection keeps them, a changed or disconnected account does not. */
  const walletScope = scopeOf(seedScope, session.revision);
  /** What is only true for the Solana account that is connected right now. */
  const accountScope = scopeOf(walletScope, connectedPubkey);
  const [pendingBurner, setPendingBurner] = useScopedState<PendingDirectBurnerState | null>(seedScope, null);
  const [directoryState, setDirectoryState] = useScopedState<DirectoryState>(accountScope, "unknown");
  /** The change to the public directory that the user is being asked about. */
  const [directoryReview, setDirectoryReview] = useScopedState<DirectoryReview>(accountScope, null);
  /** The keys of the recipient a submitted payment looked up, so that the fee preview counts what the payment does. */
  const [resolvedRecipient, setResolvedRecipient] = useScopedState<ResolvedRecipient | null>(walletScope, null);
  const [discoveredActiveCards, setDiscoveredActiveCards] = useScopedState<DiscoveredSpendingCard[]>(accountScope, NO_CARDS);
  /** The Card the person picked or opened, or "new" for the form of a new one; otherwise the page picks one that can pay. */
  const [cardChoice, setCardChoice] = useScopedState<{ assetKey: string; card: CardIdentity | "new" } | null>(accountScope, null);
  const [cardDiscoveryWarnings, setCardDiscoveryWarnings] = useScopedState<string[]>(accountScope, NO_WARNINGS);
  /** Cards this wallet had that Solana no longer lists as open, and the SOL that reached them since. */
  const [closedCards, setClosedCards] = useScopedState<KnownCard[]>(accountScope, NO_KNOWN_CARDS);
  const [closedCardSol, setClosedCardSol] = useScopedState<ClosedCardSol[]>(accountScope, NO_CLOSED_CARD_SOL);
  const validClaim = useMemo(() => extractBearerLinkFromUrl(claimLinkInput)?.link, [claimLinkInput]);
  const claimScope = scopeOf(seedScope, validClaim);
  const [claimLook, setClaimLook] = useScopedState<ClaimLinkLook | null>(claimScope, null);
  /** Counts what happened that calls for another look at the link: a claim, or a payment that ended. */
  const [claimLookAttempt, setClaimLookAttempt] = useState(0);
  const claimInspection = claimLook?.state === "claimable" ? claimLook.inspection : null;
  const [claimFeePreview, setClaimFeePreview] = useScopedState<SendFeePreviewRecord | null>(claimScope, null);
  const [claimFeePreviewStatus, setClaimFeePreviewStatus] = useScopedState<"idle" | "loading" | "ready" | "missing_mint" | "error">(claimScope, "idle");
  const [claimFeePreviewError, setClaimFeePreviewError] = useScopedState<string | null>(claimScope, null);
  const claimFieldError = claimLinkInput.trim() && !validClaim
    ? "Paste the complete audb1… code or the full Claim Link, including everything after #."
    : null;
  /**
   * Whether this wallet and network are still the ones on the page. Saved lists (links, receipts, swaps) that a
   * callback read for its own wallet are shown only then. They are stored under their own wallet either way.
   */
  const isActiveWallet = useCallback(
    () => activeClusterRef.current === cluster && loadedWalletRef.current === walletId,
    [cluster, walletId],
  );
  const showBearerLinks = (links: SavedBearerLinkRecord[]) => {
    if (isActiveWallet()) setSavedBearerLinks(links);
  };
  const showDefiTickets = (tickets: PendingDefiTicketRecord[]) => {
    if (isActiveWallet()) setPendingDefiTickets(tickets);
  };
  const showOutgoingReceipts = (receipts: SavedOutgoingReceiptRecord[]) => {
    if (isActiveWallet()) setOutgoingReceipts(receipts);
  };

  /** What is stored about payments that are still open, and about those that ended and were not read yet. */
  const [notices, setNotices] = useScopedState<PaymentNotices>(seedScope, NO_NOTICES);
  const listStores = useCallback(
    () => ({ cluster, walletId, shared: getRecordStore(), own: walletRecords() }),
    [cluster, walletId, walletRecords],
  );
  /** Up to where the user has read about payments that arrived (see `lib/received.ts`). */
  const [receivedRead, setReceivedRead] = useScopedState<number | null>(seedScope, null);
  const syncAllRef = useRef<((opts?: { force?: boolean; auto?: boolean }) => Promise<AudrenLedgerState | null | undefined>) | null>(null);
  const liveBeforeRef = useRef<{ scope: string; ids: readonly string[] }>({ scope: "", ids: [] });
  // The guard message currently on screen, with the records it is about. It is removed the moment one of those
  // records is resolved or the news it points to was read, so it never contradicts a notice.
  const networkName = cluster === "devnet" ? "Devnet" : "Mainnet";
  const guardShownRef = useRef<{ text: string; reason: InDoubtBlockError["reason"]; refersTo: readonly string[] } | null>(null);
  const dropResolvedGuardMessage = useCallback(
    (evidenceReadSucceeded: boolean) => {
      const shown = guardShownRef.current;
      if (!shown || !walletId) return;
      const scope = recordScope(cluster, walletId);
      if (guardMessageIsCurrent(shown, liveRecordIds(getRecordStore(), scope), unreadNewsIds(getRecordStore(), scope), evidenceReadSucceeded)) return;
      guardShownRef.current = null;
      setOpError((current) => (current === shown.text ? null : current));
    },
    [cluster, walletId],
  );
  /**
   * Shows what the records say now. Runs after every change of them, in this tab or another. `inRefresh`: a refresh
   * that is running made the change, so the balance it is about to show has it already.
   */
  const readNotices = useCallback((inRefresh = false) => {
    if (!walletId) return;
    const scope = recordScope(cluster, walletId);
    const found = paymentNotices(getRecordStore(), scope);
    const live = [...liveRecordIds(getRecordStore(), scope)];
    const next = { live, open: found.open, news: [...found.news, ...damagedListNotices(listStores())] };
    setNotices((shown) => (JSON.stringify(shown) === JSON.stringify(next) ? shown : next));
    dropResolvedGuardMessage(false);
    const before = liveBeforeRef.current;
    liveBeforeRef.current = { scope, ids: live };
    // A payment that ended changed the balance, and what follows from it is still to be done. An operation that runs
    // in this tab refreshes at its own end.
    const ended = before.scope === scope && before.ids.some((id) => !live.includes(id));
    if (ended && !inRefresh && operationStartedAt.current === null) {
      void syncAllRef.current?.({ force: true, auto: true });
      setClaimLookAttempt((n) => n + 1);
    }
  }, [cluster, walletId, listStores, setNotices, dropResolvedGuardMessage]);
  const settlementDeps = useCallback(
    () => buildSettlementDeps(rpc, cluster, walletId, () => readNotices()),
    [rpc, cluster, walletId, readNotices],
  );
  async function dismissNotice(id: string) {
    try {
      if (id === RECEIVED_NOTICE_ID && ledger) {
        if (!markReceivedRead(walletRecords(), cluster, ledger.pool.nextSeq)) throw new RecordNotStoredError(NOTICE_NOT_STORED);
        return readLists();
      }
      dismissDamagedList(listStores(), id);
      await markNewsRead(settlementDeps(), [id]);
    } catch (e) {
      setOpError(explainOperationError(e));
    }
  }

  /** Shows the lists of this wallet as they are stored now: claim links, open swaps, contacts, receipts. */
  const readLists = useCallback(() => {
    if (!isActiveWallet()) return;
    const own = walletRecords();
    setSavedBearerLinks(loadBearerLinks(own));
    setPendingDefiTickets(loadPendingDefiTickets(own));
    setContactBook(loadContacts(own, cluster));
    setOutgoingReceipts(loadOutgoingReceipts(own, cluster));
    setReceivedRead(loadReceivedRead(own, cluster));
  }, [cluster, isActiveWallet, walletRecords, setReceivedRead]);

  /** Ends the record of a swap whose escrow is closed and stores how it ended, for the user to read. */
  const endSwap = useCallback(
    (ticket: PendingDefiTicketRecord, result: SwapResult | null, srcDecimals: number | undefined) =>
      removePendingDefiTicketLocked(walletRecords(), ticket, () =>
        announceOutcome(settlementDeps(), {
          id: swapRecordId(ticket.ticketAddress),
          state: result === null ? "unknown" : result.outcome === "completed" ? "landed" : "failed",
          news: { text: closedSwapText(ticket, result, srcDecimals), stopsNext: result?.outcome !== "returned" },
          todo: [],
        }),
      ),
    [walletRecords, settlementDeps],
  );

  // Records that belong to one wallet (contact channels, Card counters, claim links, receipts, pending swaps)
  // are loaded for the wallet that is active and replaced when another seed is restored, so nothing of the
  // previous wallet stays in memory or is ever used for the new one. Contact channels also belong to one network.
  useEffect(() => {
    if (!hydrated || mode === "sandbox" || vaultStorageStatus === "opening" || !walletId) return;
    let active = true;
    queueMicrotask(() => {
      if (!active) return;
      loadedWalletRef.current = walletId;
      readLists();
      readNotices();
    });
    return () => {
      active = false;
    };
  }, [hydrated, mode, cluster, vaultStorageStatus, walletId, readLists, readNotices]);

  // What another tab stores is shown here as well: a payment that ended, a notice that was read, a new link or contact.
  useEffect(() => {
    if (!walletId) return;
    const follow = (name: string, onChange: () => void) =>
      watchVaultEntry({ mode, target: typeof window === "undefined" ? null : window, name, onChange });
    const stops = [
      ...recordLists(recordScope(cluster, walletId)).map((list) => follow(list.key, () => readNotices())),
      ...[SAVED_BEARER_LINKS_KEY, PENDING_DEFI_TICKETS_KEY, contactsKey(cluster), outgoingReceiptsKey(cluster), receivedKey(cluster)].map((name) =>
        follow(walletEntryName(walletId, name), readLists),
      ),
    ];
    return () => stops.forEach((stop) => stop());
  }, [mode, cluster, walletId, readLists, readNotices]);

  // Only an address that passed `checkGatewayUrl` reaches the client; the guard keeps a render alive regardless.
  const gatewayClient = useMemo(() => {
    if (!activeGatewayUrl) return null;
    try {
      return new WalletGateway(activeGatewayUrl);
    } catch {
      return null;
    }
  }, [activeGatewayUrl]);
  const routeReady = submissionMode === "direct" || gatewayClient !== null;
  const activeGatewayHost = useMemo(() => {
    if (!gatewayClient) return null;
    const check = checkGatewayUrl(gatewayClient.baseUrl);
    return check.ok ? check.host : null;
  }, [gatewayClient]);
  const thirdPartyGatewayHost = gatewayClient ? activeGateway.thirdPartyHost : null;

  // Map shielded balances by assetIdKey
  const shieldedByAssetKey = useMemo(() => {
    const m = new Map<string, bigint>();
    for (const n of recoveredNotes) {
      const k = assetIdKey(n.assetId);
      m.set(k, (m.get(k) ?? 0n) + n.amount);
    }
    return m;
  }, [recoveredNotes]);

  // Notes count toward the asset whose vault stores that full mint, never toward every asset that shares the short id.
  const assetsWithShielded = useMemo(() => {
    const noteAssets = assetsByNoteId(discoveredAssets);
    const mapped = discoveredAssets.map((a) => {
      const aid = assetIdOf(a);
      return {
        ...a,
        assetId: aid,
        shieldedBalance: noteAssets.get(aid) === a ? (shieldedByAssetKey.get(assetIdKey(aid)) ?? 0n) : 0n,
      };
    });
    return sortAssetsForDisplay(mapped);
  }, [discoveredAssets, shieldedByAssetKey]);
  const noteAssets = useMemo(() => assetsByNoteId(assetsWithShielded), [assetsWithShielded]);

  // Missing or stale notes cannot establish a balance, a shortfall or an amount for Max.
  const vaultBalanceReady = Boolean(wallet && ledger && !syncError);
  const shieldedText = (a: { shieldedBalance: bigint; decimals: number }, digits = a.decimals): string =>
    vaultBalanceReady ? formatBalance(a.shieldedBalance, a.decimals, digits) : "—";

  const visibleAssetKey = walletTab === "card" ? cardAssetKey : selectedAssetKey;
  const { visibleVaultAssets, hiddenAssetCount, hiddenBalances } = useMemo(() => {
    const customSet = new Set(customMints);
    const priority = assetsWithShielded.filter((a) =>
      a.isNativeSol || a.shieldedBalance > 0n ||
      (a.verified && isDisplayableBalance(a.publicBalance, a.decimals)) ||
      a.assetKey === visibleAssetKey || customSet.has(a.mint),
    );
    const showing = new Set(priority.map((asset) => asset.assetKey));
    const otherBalances = assetsWithShielded.filter((a) => !showing.has(a.assetKey) && isDisplayableBalance(a.publicBalance, a.decimals));
    const query = assetFilterQuery.trim().toLowerCase();
    const expanded = !query ? assetsWithShielded : assetsWithShielded.filter((a) =>
      a.symbol.toLowerCase().includes(query) || a.mint.toLowerCase().includes(query) || (a.isNativeSol && "sol".includes(query)),
    );
    return {
      visibleVaultAssets: showEmptyAssets ? expanded : priority,
      hiddenAssetCount: assetsWithShielded.length - priority.length,
      hiddenBalances: otherBalances.length,
    };
  }, [assetsWithShielded, showEmptyAssets, assetFilterQuery, visibleAssetKey, customMints]);

  const unresolvedShieldedNotes = useMemo(() => {
    return recoveredNotes.filter((n) => n.amount > 0n && !noteAssets.get(n.assetId));
  }, [noteAssets, recoveredNotes]);

  const activeAsset = useMemo(() => {
    return selectedAsset(assetsWithShielded, selectedAssetKey);
  }, [assetsWithShielded, selectedAssetKey]);

  const activeCardAsset = useMemo(() => {
    return selectedAsset(assetsWithShielded, cardAssetKey);
  }, [assetsWithShielded, cardAssetKey]);

  const activeCardAssetCards = useMemo(
    () => discoveredActiveCards.filter((c) => (c.isNativeSol ? NATIVE_SOL_ASSET_KEY : c.mint) === cardAssetKey),
    [discoveredActiveCards, cardAssetKey],
  );
  const existingCard = useMemo(
    () => shownCard({
      choice: cardChoice?.assetKey === cardAssetKey ? cardChoice.card : null,
      cards: activeCardAssetCards,
      canPay: (c) => evaluateCardTapEligibility({ storage: walletStore(), cardAddress: c.address, chainNextTap: c.nextTap }).exclusive,
    }),
    [cardChoice, cardAssetKey, activeCardAssetCards, walletStore],
  );
  /** The Card on the page. A new one pays back to the connected account when it is reclaimed. */
  const shownIdentity = useMemo((): CardIdentity | null => {
    if (existingCard) return existingCard;
    if (!activeCardAsset || !connectedPubkey) return null;
    return { cardNumber: newCardNumber, terms: newCardTerms(activeCardAsset, connectedPubkey, cluster) };
  }, [existingCard, activeCardAsset, connectedPubkey, newCardNumber, cluster]);
  const shownCardKey = shownIdentity ? cardIdentityKey(shownIdentity) : "";
  // The listing describes the same Card with new objects after every refresh; only `shownCardKey` says that it is another one.
  const shownIdentityRef = useRef(shownIdentity);
  const shownCardExistsRef = useRef(false);
  useLayoutEffect(() => {
    shownIdentityRef.current = shownIdentity;
    shownCardExistsRef.current = existingCard !== null;
  }, [shownIdentity, existingCard]);
  const cardTitle = existingCard ? cardName(existingCard.cardNumber) : "New Card";
  const cardInfoScope = scopeOf(accountScope, shownCardKey, seedRestoreNonce);
  const [cardLookupError, setCardLookupError] = useScopedState<string | null>(cardInfoScope, null);
  const [cardLiveInfo, setCardLiveInfo] = useScopedState<(ReviewedCard & {
    status: "active" | "closed" | "uninitialized";
    rent: bigint | null;
    retainedRent: bigint | null;
    exists: boolean;
    balance: bigint;
    nextTap: number;
    tapEligibility: CardTapEligibility;
  }) | null>(cardInfoScope, null);
  function resetCardSelectionState() {
    setCardFundFeePreview(null);
    setCardPayFeePreview(null);
  }
  /** Shows this Card, the form of a new one, or with null whatever the page picks for the asset. */
  function showCard(card: CardIdentity | "new" | null, assetKey = cardAssetKey) {
    resetCardSelectionState();
    setNewCardNumber(randomCardNumber());
    setCardAssetKey(assetKey);
    setCardChoice(card && { assetKey, card });
  }
  // A lookup started on a previous Card or tab must never take over a later selection.
  useLayoutEffect(() => {
    mintSelectionSeq.current++;
  }, [walletScope, mode, walletTab, permissionsSubView, selectedAssetKey, cardAssetKey, shownCardKey, opBusy]);
  const assetScope = `${walletScope}:${activeAsset?.assetKey ?? ""}`;
  const cardScope = `${walletScope}:${activeCardAsset?.assetKey ?? ""}:${shownCardKey}`;
  const [depositAmount, setDepositAmount] = useScopedState<string>(assetScope, "");
  const [sendAmount, setSendAmount] = useScopedState<string>(assetScope, "");
  const [linkAmount, setLinkAmount] = useScopedState<string>(assetScope, "");
  // A disconnected or changed account starts a new pair of swap fields.
  // Retire the old quote and any in-flight request along with its draft.
  useLayoutEffect(() => {
    swapQuoteSeqRef.current += 1;
    queueMicrotask(() => {
      setQuotingSwap(false);
      setSwapQuote(null);
      setSwapQuoteError(null);
    });
  }, [assetScope]);
  const [swapAmount, setSwapAmount] = useScopedState<string>(assetScope, "");
  const [swapOutAssetKey, setSwapOutAssetKey] = useScopedState<string>(assetScope, "");
  const [cardFundAmount, setCardFundAmount] = useScopedState<string>(cardScope, "");
  const [cardPayAmount, setCardPayAmount] = useScopedState<string>(cardScope, "");
  const [cardPayRecipient, setCardPayRecipient] = useScopedState<string>(cardScope, "");
  const [sendRecipient, setSendRecipient] = useScopedState<string>(walletScope, "");
  /** This recipient has no receiving keys, so the form offers a claim link in place of the payment. */
  const [claimLinkInstead, setClaimLinkInstead] = useScopedState<boolean>(scopeOf(walletScope, sendRecipient), false);
  const [sendInvRef, setSendInvRef] = useScopedState<string>(walletScope, "");
  const [linkInvRef, setLinkInvRef] = useScopedState<string>(walletScope, "");
  // Only an explicit Max selection is null. An empty or cleared field never spends anything.
  const [exitAmount, setExitAmount] = useScopedState<string | null>(assetScope, "");
  // A quote override belongs to one operation in one form. Changing tabs,
  // payer, recipient, amount or gateway retires that request, including Back.
  useLayoutEffect(() => {
    walletDraftRevision.current++;
    feeApprovals.current.clear();
    const previous = draftNotice.current;
    draftNotice.current = null;
    queueMicrotask(() => {
      setFeeBlock(null);
      // Leave payment outcome and recovery alerts in place.
      setOpError((current) => current === previous ? null : current);
    });
  }, [mode, walletTab, submissionMode, activeGatewayUrl, connectedPubkey, assetScope, cardScope, depositAmount, sendRecipient, sendAmount,
    sendInvRef, linkAmount, linkInvRef, claimLinkInput, cardPayRecipient, cardPayAmount, cardFundAmount, exitRecipient, exitAmount,
    defiSubView, swapAmount, swapVenue, swapSlippageBps, swapOutAssetKey]);
  useLayoutEffect(() => {
    if (operationBusy && operationStartedAt.current === null) spendSettled.current = false;
    operationStartedAt.current = operationBusy ? (operationStartedAt.current ?? walletDraftRevision.current) : null;
  }, [operationBusy]);
  const sendReference = checkReference(sendInvRef);
  const linkReference = checkReference(linkInvRef);
  const shieldAvailable = activeAsset && connectedPubkey && !activeAsset.balanceUnavailable
    ? shieldLimit(activeAsset.canonicalPublicBalance, Boolean(activeAsset.isNativeSol))
    : null;
  const splitAccount = activeAsset && !activeAsset.isNativeSol && activeAsset.publicBalance > activeAsset.canonicalPublicBalance;
  const depositInput = checkAmount(depositAmount, activeAsset?.decimals ?? 0, activeAsset && shieldAvailable !== null ? {
    available: shieldAvailable,
    symbol: tokenLabel(activeAsset),
    source: activeAsset.isNativeSol ? "after reserving 0.01 SOL for fees" : splitAccount ? "in your default token account" : "in your wallet",
  } : undefined);
  function vaultInput(raw: string, asset: typeof activeAsset) {
    return checkAmount(raw, asset?.decimals ?? 0, asset && vaultBalanceReady ? {
      available: asset.shieldedBalance, symbol: tokenLabel(asset), source: "in your private Vault",
    } : undefined);
  }
  const sendInput = vaultInput(sendAmount, activeAsset);
  const linkInput = vaultInput(linkAmount, activeAsset);
  const fundInput = vaultInput(cardFundAmount, activeCardAsset);
  const payInput = checkAmount(cardPayAmount, activeCardAsset?.decimals ?? 0, activeCardAsset && cardLiveInfo ? {
    available: cardLiveInfo.balance, symbol: tokenLabel(activeCardAsset), source: "on this Card",
  } : undefined);
  const cardAccess = cardActions(activeCardAsset, cardLiveInfo, vaultStorageStatus === "ready", hasOriginWebLocks());
  const loadCredit = cardIssuerEstimate(activeCardAsset, fundInput.amount);
  const tapCredit = cardIssuerEstimate(activeCardAsset, payInput.amount);
  const exitInput = vaultInput(exitAmount ?? "", activeAsset);
  const exitReady = exitAmount === null || exitInput.amount > 0n;
  const sendAddress = sendRecipient.trim();
  const sendRecipientError = sendAddress && !decodeFullAddress(sendAddress) && !decodeCompactAddress(sendAddress) && !isValidSolanaPubkey(sendAddress)
    ? "Enter an audpq1… or aud1… address, or a registered Solana address."
    : null;
  const solanaAddressError = (value: string) => value.trim() && !isValidSolanaPubkey(value.trim())
    ? "Enter a complete Solana wallet address."
    : null;
  const cardAddress = useMemo(() => cardPayRecipient.trim(), [cardPayRecipient]);
  const cardRecipientError = solanaAddressError(cardAddress);
  const exitRecipientError = solanaAddressError(exitRecipient);

  // Silent Auto-Sync: syncs Epoch 0 MASP ledger via pure gMA AND discovers ALL connected-wallet assets!
  // Deferred on Auditor Verifier (`mode === "permissions" && permissionsSubView === "verify"`) unless explicitly forced
  // so standalone auditors opening `#verify=audtx1…` never trigger an unnecessary full-pool sync!
  // The temporary signer of the self-paid payment being prepared or sent in this tab, if any.
  const openBurnerRef = useRef<DirectBurnerSession | null>(null);
  const directFlowRunningRef = useRef(false);
  // A fresh payment or proof check can find insufficient funds. Show the balances that led to that decision.
  const publishVaultRead = useCallback((state: AudrenLedgerState, recovered: VaultNotes, syncedAt = Date.now()) => {
    if (!isActiveWallet()) return;
    const next = {
      cluster, walletId, ledger: state, lastSyncedAt: syncedAt,
      allVaultNotes: recovered.notes, recoveredNotes: recovered.unspent, scan: recovered.channelScan,
    };
    setVaultRead((previous) => nextVaultRead(previous, next));
  }, [cluster, walletId, isActiveWallet]);
  /** How often in a row the list of open swaps could not be read. An unfinished swap can be missing from the page then. */
  const [failedSwapLookups, setFailedSwapLookups] = useScopedState<number>(seedScope, 0);
  /** The spent notes of this Vault whose open swaps were looked up. A new wallet object starts its scan again. */
  const swapLookups = useRef<{ wallet: AudrenWallet | null; spent: Set<string> }>({ wallet: null, spent: new Set() });
  // Finish a long search for repeat payments step by step, so that the page stays usable meanwhile.
  useEffect(() => {
    if (!wallet || !ledger || !vaultScan || vaultScan.complete) return;
    const timer = window.setTimeout(() => {
      if (swapLookups.current.wallet !== wallet) swapLookups.current = { wallet, spent: new Set() };
      const { read, lookForSwaps } = continueVaultScan(wallet, ledger, swapLookups.current.spent);
      publishVaultRead(ledger, read, lastSyncedAt);
      if (lookForSwaps) void syncAllRef.current?.({ force: true, auto: true });
    }, 30);
    return () => window.clearTimeout(timer);
  }, [wallet, ledger, vaultScan, lastSyncedAt, publishVaultRead]);

  // Every ledger read goes through the stale-state floor: a pool state older than one this wallet already
  // verified is refused, and each verified state raises the floor.
  const syncLedger = useCallback(
    (opts?: { verifyTouchedShards?: boolean }) =>
      syncLedgerAboveFloor(rpc, {
        storage: getVaultStorage(),
        cluster,
        programId: AUDREN.programId,
        verifyTouchedShards: opts?.verifyTouchedShards,
      }),
    [rpc, cluster],
  );
  const staleRetryRef = useRef<{ attempts: number; timer: number | null }>({ attempts: 0, timer: null });
  /** Expired swaps whose escrow was seen closed. A ledger read after that has the note their funds came back in. */
  const closedSwapsRef = useRef(new Set<string>());
  /** Tokens deposited from this page. Their vault exists, also while the pool listing does not show it yet. */
  const depositedAssetsRef = useRef<{ cluster: ClusterId; asset: ReturnType<typeof assetRef> }[]>([]);
  const refreshCardInfoRef = useRef<(() => Promise<void>) | null>(null);
  // An operation can outlast the account or Card it started with. What it refreshes at the end is what is on the
  // page then: a refresh of its own, older view would only push the current one aside.
  const refreshWallet = useCallback((opts?: { force?: boolean }) => syncAllRef.current?.(opts) ?? Promise.resolve(null), []);
  const refreshShownCard = useCallback(() => refreshCardInfoRef.current?.() ?? Promise.resolve(), []);

  /** The page as it is now, for what runs by itself: the last good read, if it is still what the page shows, and whether anything runs. */
  const watched = useRef<{ pool: AudrenLedgerState["pool"] | null; balanceReady: boolean; busy: boolean }>({ pool: null, balanceReady: false, busy: false });
  useEffect(() => {
    watched.current = { pool: ledger?.pool ?? null, balanceReady: vaultBalanceReady, busy: syncing || Boolean(operationBusy) || mode !== "wallet" };
  }, [ledger, vaultBalanceReady, syncing, operationBusy, mode]);
  /** Whether the user waits for the refresh that is running. A newer one that takes its place answers them as well. */
  const refreshAsked = useRef(false);
  /** A refresh that started by itself failed. The watch tries again, also when the pool has not moved on. */
  const refreshDue = useRef(false);

  /** `auto`: nobody asked for it. If it fails while a good read is shown, that read stays, with its time and without an error. */
  const syncAll = useCallback(
    async (opts?: { force?: boolean; auto?: boolean }) => {
      if (!modeResolved || mode === "sandbox" || balancePreview) return null;
      if (!opts?.force && mode === "permissions" && permissionsSubView === "verify") return null;
      const reqCluster = cluster;
      if (reqCluster !== activeClusterRef.current) return null;
      const { customMints: checkedMints, assetSnapshot: previous } = discoveryRef.current;
      const seq = ++syncSeqRef.current;
      const quiet = Boolean(opts?.auto) && watched.current.balanceReady && !refreshAsked.current;
      refreshAsked.current = !quiet;
      const failQuietly = () => {
        refreshDue.current = true;
        return null;
      };
      const swapsBefore = { atMs: Date.now(), tickets: walletId ? loadPendingDefiTickets(walletRecords()) : [] };
      /** Another refresh, network or wallet took over: what this one still learns is not shown. */
      const superseded = () => seq !== syncSeqRef.current || !isActiveWallet();
      const closedBefore = new Set(closedSwapsRef.current);
      // Reconcile live extension account on every refresh so silent wallet switches or disconnects update immediately
      const liveInj = getInjectedWallet();
      const liveInjPk = liveInj?.provider.publicKey?.toBase58() ?? null;
      const effectivePubkey = liveInj ? liveInjPk : connectedPubkey;
      if (liveInj && liveInjPk !== connectedPubkey) {
        setConnectedPubkey(liveInjPk);
        if (liveInjPk) setWalletLabel(liveInj.name);
        if (!exitRecipientManualRef.current) {
          setExitRecipient(liveInjPk ?? "");
        }
      }
      setSyncing(true);
      // A retry has not refreshed a stale balance until its read succeeds.
      // Each sync also notes the current slot, so that a slot read later for an expiry can be checked against it.
      void rpc.getSlot("confirmed").then(
        (slot) => slotClock.observe(slot),
        () => {},
      );
      try {
        const [assets, syncedLedger] = await Promise.all([
          // One discovery pass that lists every asset registered in the pool. Shielded notes are matched to it
          // locally, so no lookup depends on what this wallet holds.
          discoverDynamicAssets({
            rpc,
            cluster: reqCluster,
            walletAddress: effectivePubkey,
            extraMints: checkedMints,
            deposited: depositedAssetsRef.current.filter((d) => d.cluster === reqCluster).map((d) => d.asset),
            previous,
            programId: AUDREN.programId,
            epoch: 0,
          }).catch((error: unknown) => {
            if (!superseded() && !quiet) {
              mintAdditions.accept(checkedMints, []);
              setSyncError(explainOperationError(error));
            }
            return null;
          }),
          syncLedger().catch((err: unknown) => {
            if (!superseded() && !quiet) {
              if (err instanceof StaleLedgerError) {
                // The balances already shown come from a newer state and stay as they are.
                setStaleLedgerSeen(true);
                const retry = staleRetryRef.current;
                const willRetry = retry.attempts < 5;
                setSyncError(`${err.message}${willRetry ? " Retrying shortly." : ""}`);
                if (willRetry && retry.timer === null) {
                  retry.attempts += 1;
                  retry.timer = window.setTimeout(() => {
                    retry.timer = null;
                    void syncAllRef.current?.({ force: true });
                  }, 4_000);
                }
              } else {
                setSyncError(explainOperationError(err));
              }
            }
            return null;
          }),
        ]);
        const refreshDeps: SettlementDeps = { ...settlementDeps(), onChange: () => readNotices(true) };
        if (walletId) {
          // What a payment's outcome calls for does not depend on whether this refresh is still the latest.
          // Settle recorded proofs this full ledger already answers (which proof spent a note). Expiry is judged only
          // by the tail read's own slot.
          if (syncedLedger) {
            await applyLedgerSnapshot(refreshDeps, {
              nfCount: syncedLedger.pool.nfCount,
              hasNullifier: (nfHex) => syncedLedger.imt.contains(hexToBytes(nfHex)),
              outputsSince: (sinceNextSeq, commitmentsHex) => {
                const wanted = new Set(commitmentsHex);
                const found = new Set<string>();
                for (let pos = sinceNextSeq; pos < syncedLedger.leaves.length && found.size < wanted.size; pos++) {
                  const hex = recordHex(digestToBytes(syncedLedger.leaves[pos]));
                  if (wanted.has(hex)) found.add(hex);
                }
                return found;
              },
            });
          }
          await runFollowUps(refreshDeps, { cluster: reqCluster, walletId, records: walletRecords(), ledger: syncedLedger });
          readLists();
        }
        if (superseded()) return null;
        if (quiet && (!assets || !syncedLedger || (previous.cluster === reqCluster && knowsLess(previous.assets, assets)))) return failQuietly();
        if (!assets) return null;
        const finalAssets = assets;
        setAssetSnapshot({ cluster: reqCluster, owner: effectivePubkey, assets: finalAssets });
        mintAdditions.accept(checkedMints, finalAssets);
        if (syncedLedger) {
          staleRetryRef.current.attempts = 0;
          if (!wallet) {
            setSyncError(null);
            setVaultRead({ cluster: reqCluster, walletId: "", ledger: syncedLedger,
              allVaultNotes: [], recoveredNotes: [], scan: null, lastSyncedAt: Date.now() });
          }
          setStaleLedgerSeen(false);
          if (walletId) setUnjudgeable(findUnjudgeableSpends({ storage: getRecordStore(), scope: recordScope(reqCluster, walletId) }, syncedLedger.pool));
          if (wallet) {
            let rec: VaultNotes;
            try {
              rec = readVaultNotes(wallet, syncedLedger);
            } catch {
              if (quiet) return failQuietly();
              setSyncError("Couldn’t read this Vault’s notes. Retry sync before making a payment.");
              return null;
            }
            publishVaultRead(syncedLedger, rec);
            refreshDue.current = false;
            setSyncError(null);
            // Silent seed-only Claim Link auto-discovery (fast view-tag prefilter; zero ML-KEM keygen on empty slots!)
            try {
              const scannedLinks = scanSenderBearerLinks(wallet.masterSeed, syncedLedger, {
                cluster: reqCluster,
                programId: AUDREN.programId,
                spentNullifiers: syncedLedger.imt,
              });
              // A link that was reserved for a payment no record knows any more was never funded.
              const forgotten = forgottenClaimLinks(settlementDeps(), loadBearerLinks(walletRecords()), { cluster: reqCluster, nowMs: currentTimestampMs() });
              if (scannedLinks.links.length > 0 || forgotten.size > 0) {
                const origin = typeof window !== "undefined" ? window.location.origin : "https://audren.xyz";
                const clusterQs = reqCluster === "devnet" ? "?cluster=devnet&tab=links" : "?tab=links";
                const walletOwnerPkHex = bytesToHex(digestToBytes(wallet.ownerPk));
                const autoRecs: SavedBearerLinkRecord[] = scannedLinks.links.map((item) => {
                  const fullUrl = `${origin}/demo/${clusterQs}#claim=${item.link}`;
                  const sum = summarizeBearerLinkAmount(item, finalAssets);
                  return {
                    link: fullUrl,
                    amountLabel: sum.amountLabel,
                    symbol: sum.symbol,
                    cluster: reqCluster,
                    createdAtMs: currentTimestampMs(),
                    status: item.status === "claimable" ? "outstanding" : "claimed",
                    linkIndex: Number(item.linkIndex),
                    walletOwnerPkHex,
                  };
                });
                const mergedAuto = await mutateBearerLinksLocked(
                  walletRecords(),
                  (existing) => {
                    const out = existing.filter((item) => !forgotten.has(item.link));
                    for (const recItem of autoRecs) {
                      const idx = out.findIndex((r) => r.link === recItem.link);
                      if (idx >= 0) {
                        out[idx] = {
                          ...out[idx],
                          ...recItem,
                          createdAtMs: out[idx].createdAtMs || recItem.createdAtMs,
                          archived: out[idx].archived,
                        };
                      } else {
                        out.unshift(recItem);
                      }
                    }
                    return out;
                  },
                  { strict: false },
                );
                if (superseded()) return;
                setSavedBearerLinks(mergedAuto.links);
              }
            } catch {
              // Non-blocking auto-discovery; manual scan button remains available.
            }
          }
        }
        if (superseded()) return;

        // The wallet reads every Card of the program and recognizes its own with the seed, so the RPC never learns which.
        if (wallet) {
          void discoverSpendingCards(wallet.masterSeed, rpc, { programId: AUDREN.programId, cluster: reqCluster })
            .then((cardRes) => {
              if (superseded()) return;
              // A search that failed says nothing about the Cards: those already listed stay.
              if (!cardRes.searched) throw new Error(CARDS_NOT_LOOKED_UP);
              setCardDiscoveryWarnings(cardRes.warnings);
              setDiscoveredActiveCards(cardRes.active);
              const { cards } = rememberCards(walletStore(), { cluster: reqCluster, programId: AUDREN.programId }, cardRes.active);
              setClosedCards(cards.filter((known) => !cardRes.active.some((open) => open.address === known.address)));
            })
            .catch(() => {
              if (!superseded() && !quiet) setCardDiscoveryWarnings([CARDS_NOT_LOOKED_UP]);
            });
        } else {
          setDiscoveredActiveCards([]);
          setCardDiscoveryWarnings([]);
        }
        if (effectivePubkey && wallet) {
          // Keyed by the connected public wallet address, which this session already shows to the RPC provider.
          const state = await readDirectoryState(rpc, { owner: effectivePubkey, keyId: wallet.keyId, programId: AUDREN.programId, cluster: reqCluster });
          if (superseded()) return;
          if (!quiet || state !== "unknown") setDirectoryState(state);
        }

        // A Direct Self-Pay session that did not finish: forget it once it is provably empty, else offer to recover it.
        const savedBurner = directFlowRunningRef.current ? null : loadNormalizedDirectBurner(getVaultStorage(), AUDREN.programId);
        if (directFlowRunningRef.current) {
          // The payment that is running owns its temporary signer's record and the recovery banner.
        } else if (savedBurner && savedBurner.cluster === cluster) {
          const idle = await runIfFree(directPaymentLock(savedBurner.pubkey), async () => {
            const out = directBurnerIsQuiet(savedBurner, Date.now())
              ? await safelyClearEmptyDirectBurner({ rpc, entry: savedBurner, storage: getVaultStorage(), programId: AUDREN.programId })
              : null;
            if (out?.status === "cleared") return null;
            if (out?.status === "still_has_funds") return { ...out.snapshot, held: out.held };
            if (out && "replacement" in out) return { ...out.replacement, held: null };
            return { ...savedBurner, held: await readDirectBurner(rpc, savedBurner, AUDREN.programId, savedBurner.fundedSlot).catch(() => null) };
          });
          if (superseded()) return;
          // Nothing to recover while the payment runs in another tab, which holds the lock.
          if (!directFlowRunningRef.current) setPendingBurner(idle?.value ?? null);
        } else {
          // Signers an earlier answer showed empty are looked at again: their keys exist nowhere else.
          const revived = await reviveKeptDirectBurner({ rpc, storage: getVaultStorage(), cluster, programId: AUDREN.programId }).catch(() => null);
          if (superseded()) return;
          if (!directFlowRunningRef.current) setPendingBurner(revived);
        }

        // Check every pending DeFi ticket: the ones this wallet stored, plus the ones found on chain from its spent nullifiers.
        const allTickets = walletId ? loadPendingDefiTickets(walletRecords()) : [];
        const clusterTickets = allTickets.filter((t) => t.cluster === reqCluster);
        // The scan may have come further since this refresh read the ledger, so the notes are taken from it again.
        const notesNow = wallet && syncedLedger ? readVaultNotes(wallet, syncedLedger).notes : [];
        const spentNotesForDefi = syncedLedger ? spentVaultNotes(notesNow, syncedLedger) : [];
        if (wallet) {
          if (swapLookups.current.wallet !== wallet) swapLookups.current = { wallet, spent: new Set() };
          markLookedUp(swapLookups.current.spent, spentNotesForDefi);
        }
        // One listing of every open DeFi ticket in the pool, matched locally against this wallet's spent notes and
        // saved tickets: no request names a ticket address this wallet owns.
        const wantsEscrows = clusterTickets.length > 0 || spentNotesForDefi.length > 0;
        const [liveSlotNum, openEscrows] = await Promise.all([
          wantsEscrows ? rpc.getSlot("confirmed").catch(() => 0) : Promise.resolve(0),
          wantsEscrows
            ? discoverOpenDefiEscrows([...spentNotesForDefi, ...clusterTickets.map((t) => hexToBytes(t.nf1Hex))], rpc, {
                programId: AUDREN.programId,
                epoch: 0,
                commitment: "confirmed",
              }).then(
                (list) => ({ ok: true as const, list }),
                () => ({ ok: false as const, list: [] }),
              )
            : Promise.resolve({ ok: true as const, list: [] }),
        ]);
        const onchainDiscoveredEscrows = openEscrows.list;
        if (superseded()) return;
        setFailedSwapLookups((failed) => (openEscrows.ok ? 0 : failed + 1));
        const liveSlot = BigInt(liveSlotNum);
        const surviving: PendingDefiTicketRecord[] = [];
        const seenTicketAddrs = new Set<string>();
        let readAgain = false;
        const storeSwap = async (read: PendingDefiTicketRecord | null, found: PendingDefiTicketRecord) => {
          const ended = () => swapEndedSince({ storage: getRecordStore(), scope: recordScope(reqCluster, walletId) }, swapsBefore, found);
          const kept = await refreshPendingDefiTicketLocked(walletRecords(), read, found, ended).catch(() => found);
          if (kept) surviving.push(kept);
          // Solana listed it as open, so whether it has ended is asked once more.
          else if (found.status === "open") readAgain = true;
          seenTicketAddrs.add(found.ticketAddress);
        };
        const unsettled = liveRecordIds(getRecordStore(), recordScope(reqCluster, walletId));
        const decimalsOf = (ticket: PendingDefiTicketRecord) => finalAssets.find((a) => a.mint === ticket.srcMint)?.decimals;
        for (const ticket of clusterTickets) {
          // The note a swap leaves proves that it is closed, whatever the listing says.
          const result = wallet ? swapResult(wallet, hexToBytes(ticket.defiNonceHex), notesNow) : null;
          if (result) {
            await endSwap(ticket, result, decimalsOf(ticket));
            if (superseded()) return;
            continue;
          }
          const listed = onchainDiscoveredEscrows.find((e) => e.ticketAddress === ticket.ticketAddress);
          // While the payment that opens the escrow is unsettled, nothing is known about the swap. One that never
          // opened loses its record with that payment, so whatever is left here did open, unless the user discarded
          // the record of that payment: such a swap is still only prepared, and its texts say so.
          if (!listed && openEscrows.ok && !unsettled.has(spendRecordId(ticket.nf1Hex)) && liveSlot > BigInt(ticket.expirySlot)) {
            if (syncedLedger && closedBefore.has(ticket.ticketAddress)) {
              await endSwap(ticket, null, undefined);
              if (superseded()) return;
              continue;
            }
            // Closed, but the balance read above may be from before that: it is read once more first.
            closedSwapsRef.current.add(ticket.ticketAddress);
            readAgain ||= syncedLedger !== null;
          }
          // A swap is called open only when this refresh saw its ticket. Of two attempts with the same note the ticket
          // on Solana says which one opened it.
          const now: PendingDefiTicketRecord = listed
            ? { ...ticket, status: "open", defiNonceHex: bytesToHex(listed.ticket.defiNonce) }
            : { ...ticket, status: ticket.status === "open" ? "submitted" : ticket.status };
          await storeSwap(ticket, now);
        }
        // Merge any open or expired DefiTicket found on chain from the seed alone.
        for (const esc of onchainDiscoveredEscrows) {
          if (seenTicketAddrs.has(esc.ticketAddress) || (wallet && swapResult(wallet, esc.ticket.defiNonce, notesNow)) || !esc.srcAssetId || !esc.dstAssetId || !esc.srcMint || !esc.dstMint) {
            continue;
          }
          const srcSym =
            esc.srcIsNativeSol
              ? "SOL"
              : labelForMint(finalAssets, esc.srcMint);
          const dstSym =
            esc.dstIsNativeSol
              ? "SOL"
              : labelForMint(finalAssets, esc.dstMint);
          const recTkt: PendingDefiTicketRecord = {
            cluster: reqCluster,
            ticketAddress: esc.ticketAddress,
            nf1Hex: esc.nf1Hex,
            defiNonceHex: bytesToHex(esc.ticket.defiNonce),
            srcAssetId: esc.srcAssetId,
            srcMint: esc.srcMint,
            srcTokProg: esc.srcTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
            escrowSrcAta: esc.ticket.escrowSrcAta,
            escrowDstAta: esc.ticket.escrowDstAta,
            dstAssetId: esc.dstAssetId,
            dstMint: esc.dstMint,
            dstTokProg: esc.dstTokenProgram ?? SPL_TOKEN_PROGRAM_ID,
            expirySlot: esc.expirySlot.toString(),
            srcSymbol: srcSym,
            dstSymbol: dstSym,
            status: "open",
          };
          await storeSwap(null, recTkt);
        }
        if (superseded()) return;
        setPendingDefiTickets(surviving);
        if (readAgain) window.setTimeout(() => void syncAllRef.current?.({ force: true, auto: true }), 0);
        return syncedLedger;
      } finally {
        if (seq === syncSeqRef.current) {
          refreshAsked.current = false;
          setSyncing(false);
        }
      }
    },
    [modeResolved, mode, permissionsSubView, balancePreview, rpc, cluster, connectedPubkey, mintAdditions, wallet, walletId, walletStore, walletRecords, readLists, readNotices, settlementDeps, endSwap, publishVaultRead, syncLedger, slotClock,
      isActiveWallet, setCardDiscoveryWarnings, setClosedCards, setDiscoveredActiveCards, setFailedSwapLookups, setPendingBurner, setDirectoryState],
  );
  // What others paid into this Vault is news until the user has read it, in any tab.
  useEffect(() => {
    if (!wallet || !ledger || !vaultScan?.complete) return;
    queueMicrotask(() => {
      if (isActiveWallet()) setReceivedRead(reviewReceived(walletRecords(), cluster, allVaultNotes, ledger.pool.nextSeq));
    });
  }, [wallet, ledger, vaultScan, allVaultNotes, cluster, walletRecords, isActiveWallet, setReceivedRead]);
  // An RPC server that is busy usually answers a little later. One that refuses this list never does.
  useEffect(() => {
    if (syncing || failedSwapLookups === 0 || failedSwapLookups > SWAP_LOOKUP_RETRIES) return;
    const timer = window.setTimeout(() => void syncAllRef.current?.({ force: true, auto: true }), SWAP_LOOKUP_RETRY_MS * failedSwapLookups);
    return () => window.clearTimeout(timer);
  }, [syncing, failedSwapLookups]);

  // While a proof is unresolved the wallet keeps asking Solana about it with the short tail read. How it ended is
  // stored, which `readNotices` then shows. A new payment to this wallet shows after a refresh, which starts only when
  // the pool has moved on. Nothing is scheduled after this effect is torn down.
  useEffect(() => {
    if (!walletId || mode === "sandbox" || vaultStorageStatus === "opening") return;
    return watchWallet(
      settlementDeps(),
      (found) => {
        for (const slot of found.slots) slotClock.observe(Number(slot));
        dropResolvedGuardMessage(found.evidenceRead);
        // Only a full sync can attribute a spent note the short read could not.
        if (found.needsFullLedger) void syncAllRef.current?.({ force: true, auto: true });
      },
      {
        allowed: () => !document.hidden && !watched.current.busy && watched.current.pool !== null,
        look: async () => {
          const shown = watched.current.pool;
          const [account] = await rpc.getMultipleAccounts([maspPoolPda(AUDREN.programId, 0).address], "confirmed");
          if (!account || !shown) return false;
          const { nextSeq, nfCount } = parseMaspPool(account);
          if (!refreshDue.current && nextSeq <= shown.nextSeq && nfCount <= shown.nfCount) return true;
          return (await syncAllRef.current?.({ auto: true })) !== null;
        },
        onVisible: (fn) => {
          const changed = () => void (document.hidden || fn());
          document.addEventListener("visibilitychange", changed);
          return () => document.removeEventListener("visibilitychange", changed);
        },
      },
    );
  }, [walletId, mode, vaultStorageStatus, settlementDeps, dropResolvedGuardMessage, slotClock, rpc]);
  /** Whether the escrows of these swaps are closed, from the pool-wide listing: no request names a ticket of this wallet. */
  const findClosedSwaps = useCallback(
    async (tickets: readonly PendingDefiTicketRecord[]): Promise<PendingDefiTicketRecord[]> => {
      const open = await discoverOpenDefiEscrows(tickets.map((t) => hexToBytes(t.nf1Hex)), rpc, {
        programId: AUDREN.programId,
        epoch: 0,
        commitment: "confirmed",
      });
      const closed = tickets.filter((t) => !open.some((e) => e.ticketAddress === t.ticketAddress));
      for (const t of closed) closedSwapsRef.current.add(t.ticketAddress);
      return closed;
    },
    [rpc],
  );
  // A gateway returns an expired swap's funds, normally within a few minutes. While this page is open the
  // wallet looks whether that has happened, and then refreshes the balance.
  useEffect(() => {
    const pending = pendingDefiTickets.filter((t) => t.cluster === cluster);
    if (pending.length === 0 || mode === "sandbox") return;
    let busy = false;
    const timer = window.setInterval(async () => {
      if (busy || document.hidden) return;
      busy = true;
      try {
        const slot = BigInt(await rpc.getSlot("confirmed"));
        const expired = pending.filter((t) => slot > BigInt(t.expirySlot));
        if (expired.length > 0 && (await findClosedSwaps(expired)).length > 0) await syncAllRef.current?.({ force: true, auto: true });
      } catch {
        // The next tick asks again.
      } finally {
        busy = false;
      }
    }, EXPIRED_SWAP_LOOK_MS);
    return () => window.clearInterval(timer);
  }, [pendingDefiTickets, cluster, mode, rpc, findClosedSwaps]);
  // Listing every asset, Card and open swap in the pool can take a minute or more on a public RPC. After a
  // few seconds the status line says so, instead of leaving a bare spinner that looks stuck.
  useEffect(() => {
    if (!syncing) {
      queueMicrotask(() => setSyncSlow(false));
      return;
    }
    const timer = window.setTimeout(() => setSyncSlow(true), 8_000);
    return () => window.clearTimeout(timer);
  }, [syncing]);
  useEffect(() => {
    syncAllRef.current = syncAll;
    const retry = staleRetryRef.current;
    return () => {
      if (retry.timer !== null) {
        window.clearTimeout(retry.timer);
        retry.timer = null;
      }
    };
  }, [syncAll]);

  const lastHandledRestoreRef = useRef(0);
  useEffect(() => {
    const timer = window.setTimeout(() => {
      void syncAll();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [syncAll, customMints]);

  // Force a single fresh sync when the user restores the identical recovery seed (wallet identity did not change).
  useEffect(() => {
    if (seedRestoreNonce === lastHandledRestoreRef.current) return;
    lastHandledRestoreRef.current = seedRestoreNonce;
    const timer = window.setTimeout(() => {
      void syncAll({ force: true });
    }, 0);
    return () => window.clearTimeout(timer);
  }, [seedRestoreNonce, syncAll]);

  // Invalidate any in-flight async Max quote whenever asset, recipient, route, tab, cluster, or seed changes.
  useLayoutEffect(() => {
    maxResolveSeqRef.current += 1;
    queueMicrotask(() => {
      setCheckingShieldMax(false);
      setSpendMax(null);
    });
  }, [assetScope, cardScope, connectedPubkey, sendRecipient, submissionMode, activeGatewayUrl, mode, walletTab, opBusy]);

  const readCardRent = useMemo(() => cardRentReader(rpc), [rpc]);

  // Refresh active Spending Card on-chain status when on Card tab (sequence-guarded)
  const refreshCardInfo = useCallback(async () => {
    const seq = ++cardRefreshSeqRef.current;
    const reqCluster = cluster;
    const shown = shownIdentityRef.current;
    if (!wallet || !shown || !connectedPubkey) {
      setCardLiveInfo(null);
      setCardLookupError(null);
      return;
    }
    const isSol = shown.terms.assetKind === ASSET_KIND.NATIVE_SOL;
    const reclaimDest = String(shown.terms.reclaimDest);
    try {
      let meta = verifiedCardMetaRef.current.get(shownCardKey);
      if (!meta) {
        meta = await deriveCardMetaOffThread({ masterSeed: wallet.masterSeed, cardNumber: shown.cardNumber, terms: shown.terms });
        if (seq !== cardRefreshSeqRef.current || activeClusterRef.current !== reqCluster) return;
        verifiedCardMetaRef.current.set(shownCardKey, meta);
      }
      const cPda = meta.cPda;
      const cAta = meta.cAta;

      // A Card's balance and tap counter can only be read at the Card's own address; these reads show the RPC
      // provider which Card this session is looking at. They run only on the Card tab.
      const [cInfo, balInfo, { rent: cardRent, retainedRent }] = await Promise.all([
        rpc.getAccountInfo(cPda, "confirmed"),
        isSol ? null : rpc.getAccountInfo(cAta, "confirmed"),
        readCardRent(),
      ]);
      if (seq !== cardRefreshSeqRef.current || activeClusterRef.current !== reqCluster) return;
      // A closed Card leaves a small account behind for good. No account for a Card that was open is no answer.
      if (!cInfo && shownCardExistsRef.current) throw new Error("The RPC did not return it. The funds on it are safe.");
      let status: "active" | "closed" | "uninitialized" = "uninitialized";
      let chainTap = 0;
      if (cInfo && cInfo.owner === AUDREN.programId) {
        try {
          const parsed = parseCardState(cInfo.data);
          if (parsed.tombstone) {
            status = "closed";
          } else if (describesCard(parsed, meta)) {
            status = "active";
            chainTap = parsed.nextTap;
          } else {
            status = "uninitialized";
          }
        } catch {
          status = "uninitialized";
        }
      }
      const exists = status === "active";
      const tapEligibility = evaluateCardTapEligibility({
        storage: walletStorageFor(walletId),
        cardAddress: cPda,
        chainNextTap: chainTap,
      });
      const nextTap = tapEligibility.safeNextTap;
      let balance = 0n;
      if (isSol && cInfo) {
        if (cardRent === null && exists) throw new Error("Could not check the SOL reserved for Card rent. Refresh to see the spendable balance.");
        balance = exists && cardRent !== null && cInfo.lamports > cardRent ? cInfo.lamports - cardRent : 0n;
      } else if (!isSol && exists) {
        balance = tokenCardBalance(balInfo, { address: cPda, mint: String(shown.terms.mintKey),
          tokenProgram: shown.terms.assetKind === ASSET_KIND.TOKEN_2022 ? TOKEN_2022_PROGRAM_ID : SPL_TOKEN_PROGRAM_ID });
      }

      setCardLookupError(null);
      setCardLiveInfo({ address: cPda, configHash: bytesToHex(meta.configHash), reclaimDest, account: connectedPubkey, status, rent: cardRent, retainedRent, exists, balance, nextTap, tapEligibility });
      setDiscoveredActiveCards((prev) =>
        prev.flatMap((c) =>
          c.address !== cPda ? [c] : exists ? [{ ...c, balance, nextTap, remainingTaps: tapEligibility.remainingTaps }] : status === "closed" ? [] : [c],
        ),
      );
    } catch (e) {
      if (seq !== cardRefreshSeqRef.current || activeClusterRef.current !== reqCluster) return;
      setCardLiveInfo(null);
      setCardLookupError(explainOperationError(e));
    }
  }, [wallet, walletId, shownCardKey, connectedPubkey, cluster, rpc, readCardRent, setCardLiveInfo, setCardLookupError, setDiscoveredActiveCards]);

  useEffect(() => {
    refreshCardInfoRef.current = refreshCardInfo;
    if (mode !== "wallet" || walletTab !== "card") return;
    const timer = window.setTimeout(() => {
      void refreshCardInfo();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [mode, walletTab, refreshCardInfo]);

  // Like the reads of the Card on screen, this one shows the RPC provider which Cards it is about, so it runs only here.
  useEffect(() => {
    if (mode !== "wallet" || walletTab !== "card" || closedCards.length === 0) return;
    let cancelled = false;
    solOnClosedCards(rpc, AUDREN.programId, closedCards).then(
      (found) => { if (!cancelled) setClosedCardSol(found); },
      () => { /* The next refresh reads them again. */ },
    );
    return () => { cancelled = true; };
  }, [mode, walletTab, rpc, closedCards, setClosedCardSol]);

  const countFirstContactMails = useCallback((recipient: string) => firstContactMails({
    recipient, resolved: resolvedRecipient, book: contactBook, wallet, ledger,
    scope: { cluster, programId: AUDREN.programId, epoch: 0 },
    salts: () => contactSalts(allVaultNotes, loadContactSalts(getRecordStore(), { cluster, walletId })),
  }), [resolvedRecipient, contactBook, wallet, ledger, allVaultNotes, cluster, walletId]);

  // Quote only the complete, currently visible draft. Keep Card load and tap independent.
  const sendQuote = usePaymentQuote(setSendFeePreview, useMemo(() => {
    const recipientValid = Boolean(sendAddress && !sendRecipientError && !sendReference.error);
    if (mode !== "wallet" || walletTab !== "send" || !gatewayClient || !activeAsset || !activeGatewayUrl ||
      !isCompletePayment({ amountAtomic: sendInput.amount, recipientValid })) return null;
    return () => previewSpend({
      client: gatewayClient, gatewayUrl: activeGatewayUrl, mint: quoteMintForAsset(activeAsset), assetId: activeAsset.assetId,
      notes: recoveredNotes, ledger, targetAmount: sendInput.amount, nOut: NOTES_CREATED.payment,
      kemCount: countFirstContactMails(sendAddress),
    });
  }, [mode, walletTab, gatewayClient, activeGatewayUrl, activeAsset, sendAddress, sendInput.amount, sendRecipientError, sendReference.error, recoveredNotes, ledger, countFirstContactMails]));

  const linkQuote = usePaymentQuote(setLinkCreateFeePreview, useMemo(() => {
    if (mode !== "wallet" || walletTab !== "links" || !gatewayClient || !activeAsset || !activeGatewayUrl ||
      linkReference.error || !isCompletePayment({ amountAtomic: linkInput.amount })) return null;
    return () => previewSpend({
      client: gatewayClient, gatewayUrl: activeGatewayUrl, mint: quoteMintForAsset(activeAsset), assetId: activeAsset.assetId,
      notes: recoveredNotes, ledger, targetAmount: linkInput.amount, nOut: NOTES_CREATED.payment, kemCount: 0,
    });
  }, [mode, walletTab, gatewayClient, activeGatewayUrl, activeAsset, linkInput.amount, linkReference.error, recoveredNotes, ledger]));

  const quotingCard = mode === "wallet" && walletTab === "card" && cardAccess.canSpend;
  const loadQuote = usePaymentQuote(setCardFundFeePreview, useMemo(() => {
    if (!quotingCard || loadCredit?.error || !gatewayClient || !activeCardAsset || !activeGatewayUrl ||
      !isCompletePayment({ amountAtomic: fundInput.amount })) return null;
    return () => previewSpend({
      client: gatewayClient, gatewayUrl: activeGatewayUrl, mint: quoteMintForAsset(activeCardAsset), assetId: activeCardAsset.assetId,
      notes: recoveredNotes, ledger, targetAmount: fundInput.amount, nOut: NOTES_CREATED.publicPayout, kemCount: 0,
    });
  }, [quotingCard, loadCredit?.error, gatewayClient, activeGatewayUrl, activeCardAsset, fundInput.amount, recoveredNotes, ledger]));

  const tapQuote = usePaymentQuote(setCardPayFeePreview, useMemo(() => {
    const recipient = cardAddress;
    if (!quotingCard || tapCredit?.error || !gatewayClient || !activeCardAsset || !activeGatewayUrl ||
      !isCompletePayment({ amountAtomic: payInput.amount, recipientValid: isValidSolanaPubkey(recipient) })) return null;
    return async () => {
      let needsAta = false;
      if (!activeCardAsset.isNativeSol) {
        const ata = associatedTokenAddress(recipient, activeCardAsset.mint, activeCardAsset.tokenProgram).address;
        needsAta = await rpc.getAccountInfo(ata, "confirmed") === null;
      }
      const mint = quoteMintForAsset(activeCardAsset);
      const q = await gatewayClient.quote({ operation: "card_pay", mint, createRecipientAta: needsAta });
      return {
        mint, kemCount: 0, nOut: NOTES_CREATED.cardTap, gatewayUrl: activeGatewayUrl,
        feeLam: gatewayAmount(q.totalFeeAtomic), feeMint: q.feeMint, expiresAtMs: q.expiresAtMs, quotedAtMs: Date.now(),
      };
    };
  }, [quotingCard, tapCredit?.error, gatewayClient, activeGatewayUrl, activeCardAsset, cardAddress, payInput.amount, rpc]));

  // An incoming or pasted claim link is read from Solana at once, and again until it can be claimed or was claimed.
  useEffect(() => {
    if (!validClaim || mode === "sandbox") return;
    return watchClaimLink({ link: validClaim, readLedger: syncLedger, describeFailure: explainOperationError, onLook: setClaimLook });
  }, [validClaim, mode, syncLedger, claimLookAttempt, setClaimLook]);
  useEffect(() => {
    if (!validClaim || !ledger) return;
    let active = true;
    queueMicrotask(() => {
      if (active) setClaimLook((shown) => lookInLedger(shown, validClaim, ledger));
    });
    return () => {
      active = false;
    };
  }, [validClaim, ledger, setClaimLook]);

  // An incoming link only needs a fee quote while the user is looking at it.
  useEffect(() => {
    let cancelled = false;
    if (
      mode !== "wallet" ||
      walletTab !== "links" ||
      !gatewayClient ||
      !activeGatewayUrl ||
      !claimInspection
    ) {
      queueMicrotask(() => {
        if (!cancelled) {
          setClaimFeePreview(null);
          setClaimFeePreviewStatus("idle");
          setClaimFeePreviewError(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    const firstNote = claimInspection.unspentNotes[0];
    const matched = noteAssets.get(firstNote.assetId);
    if (!matched) {
      queueMicrotask(() => {
        if (!cancelled) {
          setClaimFeePreview(null);
          setClaimFeePreviewStatus("missing_mint");
          setClaimFeePreviewError(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    const qMint = quoteMintForAsset(matched);
    queueMicrotask(() => {
      if (!cancelled) {
        setClaimFeePreviewStatus("loading");
        setClaimFeePreviewError(null);
      }
    });
    const claimShards = newImtShardsOf(ledger, [firstNote]);
    void gatewayClient.quote(vaultQuoteRequest({ mint: qMint, suiteId: SUITE_1IN_UNION, nOut: NOTES_CREATED.claim, kemCount: 0, newImtShards: claimShards }))
      .then((q) => {
        if (cancelled) return;
        setClaimFeePreview(
          quotePreview(q, {
            mint: qMint,
            kemCount: 0,
            nOut: NOTES_CREATED.claim,
            suiteId: SUITE_1IN_UNION,
            newImtShards: claimShards,
            gatewayUrl: activeGatewayUrl,
            spends: [firstNote],
          }),
        );
        setClaimFeePreviewStatus("ready");
        setClaimFeePreviewError(null);
      })
      .catch((err) => {
        if (!cancelled) {
          setClaimFeePreview(null);
          setClaimFeePreviewStatus("error");
          setClaimFeePreviewError(explainOperationError(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [mode, walletTab, gatewayClient, activeGatewayUrl, claimInspection, noteAssets, ledger, claimQuoteAttempt, setClaimFeePreview, setClaimFeePreviewError, setClaimFeePreviewStatus]);

  // Keep a freshly checked fee for the next review. Do not replace a newer
  // discovery or mark an unavailable public balance as current.
  const rememberIssuerFee = useCallback((asset: DiscoveredAsset, live: IssuerFee) => {
    if (formatTransferFeeKey(asset) === formatTransferFeeKey(live)) return;
    setAssetSnapshot((previous) => {
      if (previous !== assetSnapshot) return previous;
      return {
        ...previous,
        assets: previous.assets.map((item) => item.assetKey === asset.assetKey ? { ...item, ...live } : item),
      };
    });
  }, [assetSnapshot]);

  // Live Withdrawal Preview on Withdraw tab (checks ACTUAL recipient ATA existence!)
  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => { if (!cancelled) setExitPreviewError(null); });
    if (mode !== "wallet" || walletTab !== "exit" || !activeAsset || !ledger || !exitReady || !routeReady) {
      queueMicrotask(() => {
        if (!cancelled) {
          setExitPreview(null);
          setExitPreviewCtx(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    const notesForAsset = recoveredNotes.filter(
      (n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1],
    );
    if (notesForAsset.length === 0) {
      queueMicrotask(() => {
        if (!cancelled) {
          setExitPreview(null);
          setExitPreviewCtx(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    /** Only a deliberate Max selection asks for the most that one withdrawal can pay out. */
    let targetAmt: bigint | null;
    try {
      targetAmt = exitAmount === null ? null : parseStrictWebAmount(exitAmount, activeAsset.decimals);
    } catch {
      queueMicrotask(() => {
        if (!cancelled) {
          setExitPreview(null);
          setExitPreviewCtx(null);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    const exitAssetKeySnap = activeAsset.assetKey;
    const exitMintSnap = activeAsset.isNativeSol ? "11111111111111111111111111111111" : activeAsset.mint;
    const dstOwner = exitRecipient.trim();
    const gwUrlSnap = activeGatewayUrl ?? "";
    const notesKeySnap = formatWithdrawalNotesKey(notesForAsset);
    const pauseSnap = ledger.config.paused;
    const tfKeySnap = formatTransferFeeKey({
      hasTransferFee: activeAsset.hasTransferFee,
      transferFeeBps: activeAsset.transferFeeBps,
      transferFeeMax: activeAsset.transferFeeMax,
      transferFeeEpochUnknown: activeAsset.transferFeeEpochUnknown,
    });
    // The preview reads the destination's token account from RPC and, on a gateway route, asks for quotes,
    // so it runs once the amount and destination are complete and have stopped changing.
    const cancelPreview = scheduleFeePreview({
      complete: targetAmt === null ? isValidSolanaPubkey(dstOwner) : isCompletePayment({ amountAtomic: targetAmt, recipientValid: isValidSolanaPubkey(dstOwner) }),
      clear: () => {
        setExitPreview(null);
        setExitPreviewCtx(null);
      },
      ask: () => {
        void (async () => {
          if (activeAsset.transferFeeEpochUnknown) {
            // Recalculate after this mint's actual fee is known. Never promise a payout based on a cached rate.
            const live = await readIssuerFee(rpc, activeAsset);
            if (!cancelled) rememberIssuerFee(activeAsset, live);
            return;
          }
          let needsRecipientAta = false;
          if (!activeAsset.isNativeSol && isValidSolanaPubkey(dstOwner)) {
            const ata = associatedTokenAddress(dstOwner, activeAsset.mint, activeAsset.tokenProgram).address;
            const info = await rpc.getAccountInfo(ata, "confirmed");
            needsRecipientAta = info === null;
          }
          const plan = await resolveWithdrawalPlan({
            mint: exitMintSnap,
            assetId: activeAsset.assetId,
            targetAmt,
            notes: notesForAsset,
            poolPauseState: pauseSnap,
            isDirect: submissionMode === "direct",
            hasTransferFee: activeAsset.hasTransferFee,
            transferFeeBps: activeAsset.transferFeeBps,
            transferFeeMax: activeAsset.transferFeeMax,
            transferFeeEpochUnknown: activeAsset.transferFeeEpochUnknown,
            countNewShards: (spends) => newImtShardsOf(ledger, spends),
            fetchQuote: gatewayClient
              ? async (op, suiteId, newImtShards): Promise<WithdrawalQuoteInfo> => {
                  const q = await gatewayClient.quote(vaultQuoteRequest({ mint: quoteMintForAsset(activeAsset), suiteId, nOut: op === "exit" ? 0 : NOTES_CREATED.publicPayout, kemCount: 0, newImtShards, createRecipientAta: needsRecipientAta }));
                  return {
                    operation: op,
                    feeAmt: gatewayAmount(q.totalFeeAtomic),
                    feeMint: q.feeMint,
                    feeDest: q.feeDest,
                    quoteId: q.quoteId,
                    expiresAtMs: q.expiresAtMs,
                    quotedAtMs: Date.now(),
                  };
                }
              : undefined,
          });
          if (!cancelled) {
            setExitPreview(plan);
            setExitPreviewCtx({
              assetKey: exitAssetKeySnap,
              mint: exitMintSnap,
              targetAmt,
              dstOwner,
              gatewayUrl: gwUrlSnap,
              dstAtaMissing: needsRecipientAta,
              notesKey: notesKeySnap,
              poolPauseState: pauseSnap,
              transferFeeKey: tfKeySnap,
              decimals: activeAsset.decimals,
              tokenProgram: activeAsset.tokenProgram,
              plan,
            });
          }
        })().catch((cause) => {
          if (!cancelled) {
            setExitPreview(null);
            setExitPreviewCtx(null);
            setExitPreviewError(explainOperationError(cause));
          }
        });
      },
    });
    return () => {
      cancelled = true;
      cancelPreview();
    };
  }, [mode, walletTab, activeAsset, ledger, recoveredNotes, exitAmount, exitReady, exitRecipient, submissionMode, routeReady, gatewayClient, activeGatewayUrl, rpc, exitQuoteAttempt, rememberIssuerFee]);

  // =========================================================================
  // Isolated Sandbox Callbacks (NEVER touch production Card keys or localStorage!)
  // =========================================================================

  async function runLocalCardDemoTap(): Promise<CardDemoResult> {
    demoCardRef.current ??= { seed: randomBytes(32), nextTap: 0 };
    const result = await runCardDemoTap(demoCardRef.current);
    setCardDemoCount(demoCardRef.current.nextTap);
    return result;
  }

  function runContactChannelDemo(): Promise<{ ok: boolean; detail: string; ms: number }> {
    const t0 = performance.now();
    const bob = AudrenWallet.fromSeed(randomBytes(32));
    const aid = deriveNativeSolAssetId();
    const amt1 = 1_500_000_000n;
    const first = sendFirstContact({ senderSeed: randomBytes(32), recipient: bob, amount: amt1, assetId: aid, cluster, invRef: "INV-1001" });
    const rec1 = receiveStealthXwing(bob.identity, first.mail1166, first.cm);
    if (!rec1) {
      return Promise.resolve({ ok: false, detail: "X-Wing decapsulation failed", ms: performance.now() - t0 });
    }
    // Rotate channel and send compact 55 B repeat payment with encrypted 88-bit invoice reference!
    first.channel.rotate();
    const amt2 = 250_000_000n;
    const memo2 = first.channel.sealPaymentRandom(CH_DIR_INIT_TO_RESP, amt2, aid, "INV-1002");
    const rec2 = rec1.channel.openPaymentAnyEpoch(CH_DIR_INIT_TO_RESP, memo2.viewTag, memo2.memo55, 8, memo2.cm);
    const ms = performance.now() - t0;
    return Promise.resolve({
      ok: Boolean(rec2 && rec2.note.amount === amt2),
      ms,
      detail: rec2
        ? `X-Wing first-contact (${first.mail1166.length} B) -> rotated Contact Channel (epoch ${rec2.rotEpoch}) -> 55 B repeat memo + encrypted invoice ref + 24-bit view tag decrypted cleanly.`
        : "Repeat 55 B Contact Channel decryption failed",
    });
  }

  // =========================================================================
  // Wallet Connection & Transaction Signing Helpers
  // =========================================================================

  async function handleConnectWallet(fromToolbar = false) {
    // Keep a connection error beside the button that initiated it.
    const reportError = fromToolbar ? setConnectError : showDraftError;
    setConnectError(null);
    if (!fromToolbar) setOpError(null);
    const inj = getInjectedWallet();
    if (!inj) {
      reportError("No supported Solana wallet detected. Open this page in Phantom or Solflare.");
      return;
    }
    try {
      const res = await inj.provider.connect();
      const pk = res.publicKey.toBase58();
      setConnectedPubkey(pk);
      setWalletLabel(inj.name);
      if (!exitRecipientManualRef.current) {
        exitRecipientManualRef.current = false;
        setExitRecipient(pk);
      }
    } catch (e) {
      reportError(explainOperationError(e));
    }
  }

  async function verifyGatewayInfo(client: WalletGateway): Promise<GatewayInfo> {
    const info = await client.info();
    if (info.protocol !== "audren-gateway/v1") {
      throw new GatewayMismatchError(`This gateway does not speak audren-gateway/v1. ${gatewayReported(`protocol ${info.protocol}`)}`);
    }
    if (info.programId !== AUDREN.programId) {
      throw new GatewayMismatchError(`This gateway serves a different program than Audren. ${gatewayReported(`program ${info.programId}`)}`);
    }
    if (info.cluster !== cluster) {
      throw new GatewayMismatchError(`This gateway serves another network than the one selected (${cluster}). ${gatewayReported(`network ${info.cluster}`)}`);
    }
    return info;
  }

  function feeAssetOf(asset: DiscoveredAsset): FeeAsset {
    return {
      mint: quoteMintForAsset(asset),
      isNativeSol: Boolean(asset.isNativeSol),
      decimals: asset.decimals,
      symbol: tokenLabel(asset),
    };
  }

  /**
   * Fee gate in front of every relay. Throws `GatewayFeeBlockedError` when the fee breaks the wallet's
   * policy and the user has not approved exactly that fee for this gateway, network, asset and amount.
   */
  function requireFeeAllowed(q: { feeAtomic: bigint; feeMint?: string; asset: FeeAsset; amountAtomic: bigint }): void {
    if (!activeGatewayUrl) return;
    assertGatewayFeeAllowed({ ...q, gatewayUrl: activeGatewayUrl, cluster, approval: feeApprovals.current.current });
  }

  function reportOperationError(e: unknown, action?: RelayAction): void {
    if (e instanceof WalletDraftError) {
      showDraftError(e.message);
      return;
    }
    if (e instanceof GatewayFeeBlockedError && action) {
      if (pageMovedOn()) {
        // "Pay this fee anyway" repeats the action with what the page holds now, which is not what this fee was for.
        showDraftError(`${relayActionLabel(action)} was paused and nothing was sent. ${describeRejectedFee(e.verdict, e.asset).sentence} Start it again to decide about this fee.`);
        return;
      }
      setFeeBlock({ error: e, action });
      setOpError(null);
      return;
    }
    if (e instanceof StaleLedgerError || (e instanceof PaymentNotCompletedError && e.cause instanceof StaleLedgerError)) setStaleLedgerSeen(true);
    guardShownRef.current = e instanceof InDoubtBlockError ? { text: e.message, reason: e.reason, refersTo: e.refersTo } : null;
    // Until a payment is settled, only errors that name their own outcome come after it left the browser.
    setOpError(action && !hasFinalText(e) && !spendSettled.current ? `${explainOperationError(e)} ${relayActionUndone(action)}` : explainOperationError(e));
    // After an earlier or a stopped payment the balances shown may be out of date.
    if (e instanceof InDoubtBlockError || e instanceof PaymentNotCompletedError) void refreshWallet({ force: true });
  }

  /**
   * The current slot, for computing an expiry. A slot that does not fit the slots this session read
   * earlier is refused (`ImplausibleSlotError`): an overstated slot would keep a payment "possibly still
   * landing", and the funds behind it tied up, for as long as the RPC cared to claim.
   */
  async function readPlausibleSlot(): Promise<bigint> {
    return BigInt(slotClock.accept(await rpc.getSlot("confirmed")));
  }

  /** Expiry the wallet puts on every spend proof (see `VALIDITY_SLOTS`). */
  async function proofValidUntilSlot(): Promise<bigint> {
    return (await readPlausibleSlot()) + (gatewayClient ? VALIDITY_SLOTS.gatewayProof : VALIDITY_SLOTS.selfPaidProof);
  }

  /**
   * Creates the temporary signer for a Direct Self-Pay payment and records it for recovery. This happens
   * before proving, because the proof names this signer as the only account allowed to submit it.
   */
  /** One temporary signer at a time: its SOL has to be back before the next payment gets another. */
  function requireNoLeftoverBurner(): void {
    const existing = loadNormalizedDirectBurner(getVaultStorage(), AUDREN.programId);
    if (existing && existing.cluster === cluster) {
      throw new WalletDraftError("An earlier payment left SOL with a temporary signer. Choose Recover SOL in the notice above, then try again.");
    }
  }

  async function openDirectBurner(resumable: boolean): Promise<DirectBurnerSession> {
    if (!connectedPubkey) throw new WalletDraftError("Connect your Solana wallet first for Direct Self-Pay.");
    requireNoLeftoverBurner();
    const { signer, secretKey64 } = generateEd25519Signer();
    const nonce = BigInt(currentTimestampMs());
    const bufferAddress = proofBufPda(AUDREN.programId, signer.publicKey, nonce).address;
    const proofStateAddress = resumable ? proofStatePda(AUDREN.programId, signer.publicKey, nonce).address : undefined;
    directFlowRunningRef.current = true;
    try {
      const created = await guardedVaultWrite(DIRECT_BURNER_LOCK_NAME, () =>
        createDirectBurnerRecord(
          getVaultStorage(),
          {
            secretHex: bytesToHex(secretKey64),
            pubkey: signer.publicKey,
            owner: connectedPubkey,
            cluster,
            bufferAddress,
            bufferNonce: nonce.toString(),
            ...(proofStateAddress ? { proofStateAddress } : {}),
            fundingSubmitted: false,
            createdAtMs: Date.now(),
          },
          AUDREN.programId,
        ),
      );
      if (!created.ok) {
        if (!created.existing) {
          throw new Error(
            "This browser does not let the page store data, so the temporary signer that holds the SOL for a self-paid transaction could not be kept safe. Nothing was sent. Allow site data for this page, or use a gateway.",
          );
        }
        throw new Error(
          `Another Direct Self-Pay session is active on ${created.existing.cluster === "devnet" ? "Devnet" : "Mainnet"} — recover it before starting a new one.`,
        );
      }
      const release = await holdLock(directPaymentLock(signer.publicKey));
      const session: DirectBurnerSession = { signer, nonce, bufferAddress, proofStateAddress, record: created.saved, started: false, release };
      openBurnerRef.current = session;
      return session;
    } catch (err) {
      directFlowRunningRef.current = false;
      throw err;
    }
  }

  /** Drops a temporary signer that was recorded but never funded or used, because the payment stopped before it started. */
  async function discardUnusedDirectBurner(): Promise<void> {
    const session = openBurnerRef.current;
    openBurnerRef.current = null;
    if (!session || session.started) return;
    directFlowRunningRef.current = false;
    await withDirectBurnerLock(() => removeDirectBurnerIfMatches(getVaultStorage(), session.record, AUDREN.programId)).catch(() => {});
    session.release();
  }

  /**
   * Returns what a temporary signer still holds to the wallet that funded it and forgets the signer. What cannot be
   * returned now is offered in the recovery banner; this never throws, because the payment it belongs to has its own outcome.
   */
  async function returnDirectBurnerSol(entry: PersistedDirectBurner, burnerSigner: Ed25519Signer, sinceSlot?: number) {
    const recovery = await recoverDirectBurner({
      rpc, entry, burnerSigner, storage: getVaultStorage(), programId: AUDREN.programId, sinceSlot,
    }).catch(() => null);
    const out = recovery?.cleared;
    if (out?.status === "cleared") setPendingBurner(null);
    else if (out && "replacement" in out) setPendingBurner({ ...out.replacement, held: null });
    else setPendingBurner({ ...entry, held: out?.status === "still_has_funds" ? out.held : null });
    return recovery;
  }

  /**
   * Who may submit the proof about to be made. Every spend proof names one submitter: the gateway's fee
   * payer on a gateway route, or on the self-paid route a temporary signer only this wallet holds. Nobody
   * else can replay such a proof, whichever transactions it was published in.
   */
  async function bindProofSubmitter(
    gatewayFeePayer: string | undefined,
    resumable: boolean,
  ): Promise<{ boundRelayer: string; directBurner: DirectBurnerSession | null }> {
    if (gatewayFeePayer) return { boundRelayer: gatewayFeePayer, directBurner: null };
    const directBurner = await openDirectBurner(resumable);
    return { boundRelayer: directBurner.signer.publicKey, directBurner };
  }

  /** Shows a payment that went through. With that its stored news is read, in every tab. */
  function showPaid(id: string, result: NonNullable<typeof opSuccess>) {
    // On the page of another wallet it would say nothing true. The news stays for when this one is opened again.
    if (!isActiveWallet()) return;
    setOpSuccess(result);
    void markNewsRead(settlementDeps(), [id]).catch(() => {});
  }

  function showEarlierLanded(settled: { id: string; earlierLabel: string }) {
    showPaid(settled.id, {
      title: "This payment landed through an earlier attempt",
      signatures: [],
      detail: describeEarlierAttemptLanded(settled.earlierLabel),
    });
  }

  /** The operation ended in a notice, which is shown above the balances. */
  async function pointToNotices(): Promise<void> {
    setNoticesToShow((n) => n + 1);
    await refreshWallet({ force: true });
  }

  async function signAndSendWithExtension(
    instructions: SolanaInstruction[],
    callbacks?: {
      /** `lastValidBlockHeight` is absent when the wallet chose the blockhash, or sends by itself and may choose one. */
      onBeforeBroadcast?: (lastValidBlockHeight?: number) => Promise<void> | void;
      onSignature?: (sig: string) => Promise<void> | void;
      onConfirmed?: (slot?: number) => Promise<void> | void;
      computeUnitLimit?: number;
      /** Last slot in which what this transaction starts can settle. After it the wallet is not asked again. */
      validUntilSlot?: bigint;
    },
  ): Promise<string> {
    if (!connectedPubkey) throw new WalletDraftError("Connect your Solana wallet first.");
    const inj = getInjectedWallet();
    const standard = inj && standardSigner(inj.name, connectedPubkey, cluster);
    if (!inj || (!standard && !inj.provider.signTransaction && !inj.provider.signAndSendTransaction)) {
      throw new Error("Connected wallet does not expose signTransaction.");
    }
    const COMPUTE_BUDGET_PID = "ComputeBudget111111111111111111111111111111";
    const hasCb = instructions.some((ix) => ix.programId === COMPUTE_BUDGET_PID);
    const prioMicro = cluster === "mainnet-beta" ? 25_000n : 2_000n;
    const compile = (recentBlockhash: string): { wire: Uint8Array; messageBytes: Uint8Array; useV1: boolean } => {
      const legacy = (ixs: SolanaInstruction[]) => {
        const legacyTx = compileLegacyMessage({ feePayer: connectedPubkey, recentBlockhash, instructions: ixs });
        return { wire: serializeLegacyTransaction(legacyTx, [new Uint8Array(64)]), messageBytes: legacyTx.messageBytes, useV1: false };
      };
      try {
        for (const ixs of hasCb ? [instructions] : [[buildSetComputeUnitPriceIx(prioMicro), ...instructions], instructions]) {
          const tx = legacy(ixs);
          if (tx.wire.length <= 1_232) return tx;
        }
      } catch {
        // Too large for the older format; version 1 carries it.
      }
      const v1 = compileV1Message({
        feePayer: connectedPubkey,
        recentBlockhash,
        instructions,
        config: {
          computeUnitLimit: callbacks?.computeUnitLimit ?? 200_000,
          priorityFeeLamports: cluster === "mainnet-beta" ? 5_000n : 1_000n,
        },
      });
      return { wire: serializeV1Transaction(v1, [new Uint8Array(64)]), messageBytes: v1.messageBytes, useV1: true };
    };
    // Everything was prepared for the account shown on the page. The extension may be on another one by now.
    const refuseAnotherAccount = () => {
      const switched = accountSwitchRefusal(connectedPubkey, inj.provider.publicKey?.toBase58() ?? null);
      if (switched) throw new AccountSwitchedError(switched);
    };
    const prepare = async () => {
      const bh = await rpc.getLatestBlockhash("confirmed");
      const { wire, messageBytes, useV1 } = compile(bh.blockhash);
      refuseAnotherAccount();
      return { ...bh, useV1, wire, txShim: { serialize: () => wire, serializeMessage: () => messageBytes } };
    };
    let sig: string;
    let signedBytes: Uint8Array | null = null;
    if (standard || inj.provider.signTransaction) {
      const { prepared: bh, signed } = await signInTime(rpc, prepare, async ({ wire, txShim, useV1 }) => {
        if (useV1 && standard?.signsV1 === false) throw new Error(WALLET_CANNOT_SIGN_V1);
        try {
          return standard ? await standard.sign(wire) : (await inj.provider.signTransaction!(txShim)).serialize();
        } catch (signErr) {
          if (isWalletPromptUserRejection(signErr)) throw new WalletRequestCanceled(signErr);
          if (useV1 && !standard) throw new Error(WALLET_CANNOT_SIGN_V1);
          const tagged = signErr instanceof Error ? signErr : new Error(String(signErr));
          (tagged as Error & { __audrenWalletPromptRejected?: boolean }).__audrenWalletPromptRejected = true;
          throw tagged;
        }
      }, () => setOpBusy("That approval came after the transaction had expired, so it was not sent. Approve it once more in your wallet…"), callbacks?.validUntilSlot);
      setOpBusy("Confirming the transaction on Solana…");
      signedBytes = signed;
      // The id the wallet tracks is read from the bytes it is about to send; a wallet that returns bytes without
      // a signature has not signed, and nothing is sent.
      const expectedSignature = signatureFromSignedWire(signedBytes);
      if (!expectedSignature) throw new Error("The connected wallet returned a transaction without a signature. Nothing was sent.");
      await callbacks?.onBeforeBroadcast?.(wireUsesBlockhash(signedBytes, bh.blockhash) ? bh.lastValidBlockHeight : undefined);
      const { acknowledged } = await sendSignedWalletTransaction(rpc, signedBytes, expectedSignature);
      sig = expectedSignature;
      if (!acknowledged) signedBytes = null;
      await callbacks?.onSignature?.(sig);
    } else {
      const { txShim, useV1 } = await prepare();
      await callbacks?.onBeforeBroadcast?.();
      // Writing the record can take a while, for example while another tab holds its lock.
      refuseAnotherAccount();
      try {
        const sent = await inj.provider.signAndSendTransaction!(txShim, { preflightCommitment: "confirmed" });
        sig = sent.signature;
      } catch (err) {
        if (!isWalletPromptUserRejection(err)) throw new Error(walletSendOutcomeUnknown(err, useV1));
        throw new WalletRequestCanceled(err);
      }
      await callbacks?.onSignature?.(sig);
    }
    let rebroadcastTimer: ReturnType<typeof setInterval> | null = null;
    if (signedBytes) {
      const wire = signedBytes;
      rebroadcastTimer = setInterval(() => {
        void rpc.sendRawTransaction(wire, { skipPreflight: true, maxRetries: 0 }).catch(() => {});
      }, 3_000);
    }
    try {
      const { slot } = await confirmSentTransaction(rpc, sig);
      await callbacks?.onConfirmed?.(slot);
    } finally {
      if (rebroadcastTimer !== null) clearInterval(rebroadcastTimer);
    }
    return sig;
  }

  /**
   * Direct Self-Pay executor (zero gateway needed!): funds an ephemeral local Ed25519 burner with
   * exact SOL for temporary ProofBuf rent + tx fees (protected by `direct-recovery.ts`), uploads chunks
   * via `0x09 WriteProofChunk` (every V1 tx strictly <= 4,096 B), executes settlement (which auto-closes
   * `ProofBuf` and refunds 100% rent!), optionally runs post-settlement V1 steps (e.g. `0x0E SettleDefiEscrow`
   * with `1.4M CU`), and immediately sweeps all leftover SOL back to the user's connected wallet —
   * including automatic reclaim on any mid-flow failure!
   */
  async function executeDirectSelfPay(params: {
    proofBytes: Uint8Array;
    /** The notes this payment spends, and the ledger its proof was made from. Not set for a Card payment. */
    spend?: { nullifiers: readonly Uint8Array[]; ledger: AudrenLedgerState };
    buildSettlementIx?: (
      payer: string,
      proofBufAddr: string | null,
      proofInline: Uint8Array,
      /** `spend.ledger`, or on a retry the ledger as it is now: the nullifier witness has to come from it. */
      live?: AudrenLedgerState,
    ) => SolanaInstruction | Promise<SolanaInstruction>;
    resumable?: {
      buildStartIx: (
        payer: string,
        proofBufAddr: string,
        pstateNonce: bigint,
      ) => { instruction: SolanaInstruction; proofStateAddress: string };
      buildFinishIx: (
        payer: string,
        proofBufAddr: string,
        proofStateAddress: string,
        live: AudrenLedgerState,
      ) => SolanaInstruction;
    };
    setupIxs?: (payer: string) => SolanaInstruction[] | Promise<SolanaInstruction[]>;
    postSettleSteps?: (payer: string) => Promise<SelfPayStep[]>;
    /** Runs when one of `postSettleSteps` failed, before the failure is passed on. */
    undoSteps?: (payer: string) => Promise<SelfPayStep[]>;
    computeUnitLimit?: number;
    heapSize?: number;
    fundLamportsOverride?: bigint;
    extraAccountDataSizes?: readonly number[];
    extraTxCount?: number;
    /**
     * The temporary signer, when it was created before proving so that the proof could name it. Without
     * one (a payment that carries no proof), a signer is created here.
     */
    session?: DirectBurnerSession;
    /**
     * Awaited once, immediately before the first transaction that carries proof bytes (the first proof
     * upload, or the settling transaction when the proof travels inside it). A rejection stops the flow
     * before any proof byte is published.
     */
    onProofPublish?: () => Promise<void>;
    /**
     * Awaited immediately before a transaction that settles the spend is signed and broadcast, with the block
     * height after which none signed so far can land. A rejection stops the broadcast.
     */
    onSettlementBroadcast?: (tx: SettlingTx) => Promise<void> | void;
    /** Last slot at which the proof can settle; until then a stale nullifier witness is replaced and sent again. */
    validUntilSlot?: bigint;
  }): Promise<string[]> {
    if (!connectedPubkey) throw new WalletDraftError("Connect your Solana wallet first for Direct Self-Pay.");
    // Chunk payload strictly <= 3,600 B with 0 B inline tail so every 0x09 V1 tx stays <= ~3,890 B (< 4,096 B)
    // and ProofBuf.total_len equals the exact buffered proof length expected by `program/src/helpers.rs`!
    const plan = params.proofBytes.length > 0
      ? planProofChunks(params.proofBytes, 3_600, 0)
      : { chunks: [], inlineTail: new Uint8Array(0) };
    const needsBuf = plan.chunks.length > 0;
    const bufTotalLen = params.proofBytes.length - plan.inlineTail.length;
    const baselineLamports =
      params.fundLamportsOverride ?? (needsBuf || params.resumable ? directProofAdvance(Boolean(params.resumable)) : 10_000_000n);
    const accountDataSizes: number[] = [...(params.extraAccountDataSizes ?? [])];
    if (needsBuf) accountDataSizes.push(48 + bufTotalLen);
    if (params.resumable) accountDataSizes.push(4_288);
    let fundLamports = baselineLamports;
    if (accountDataSizes.length > 0) {
      const rent1024 = await rpc.getMinimumBalanceForRentExemption(1_024).catch(() => null);
      const lpb = lamportsPerByteFromRent1024(rent1024);
      const totalTxs = 1 + plan.chunks.length + (params.resumable ? 2 : 1) + (params.extraTxCount ?? 0) + 1;
      fundLamports = computeDirectSelfPayFundingLamports({
        accountDataSizes,
        txCount: totalTxs,
        rentLamportsPerByte: lpb,
        minBaselineLamports: baselineLamports,
      });
    }
    const walletLamports = await rpc.getBalance(connectedPubkey).catch(() => null);
    const shortfall = directFundingShortfall(fundLamports, walletLamports);
    if (shortfall) throw new WalletDraftError(`${shortfall.reason} ${shortfall.action}`);

    const session = params.session ?? (await openDirectBurner(Boolean(params.resumable)));
    if (session.started || Boolean(params.resumable) !== Boolean(session.proofStateAddress)) {
      throw new Error("This temporary signer cannot be used for this payment.");
    }
    session.started = true;
    directFlowRunningRef.current = true;
    const burner = session.signer;
    const nonce = session.nonce;
    const bufAddr = session.bufferAddress;
    let curRec: PersistedDirectBurner = session.record;
    /** Slot of the last transaction of this payment that Solana confirmed. */
    let lastSlot: number | undefined;
    const record = async (patch: Partial<PersistedDirectBurner>) => {
      const merged = await withDirectBurnerLock(() => mergeDirectBurnerPostBroadcast(getVaultStorage(), { ...curRec, ...patch }, AUDREN.programId));
      if (merged.ok) curRec = merged.saved;
    };
    // The payment is recorded before its first proof byte is published, and this signer has one settling
    // transaction under way at a time (see `createSelfPayGate`).
    const gate = createSelfPayGate({ onProofPublish: params.onProofPublish, onSettlementBroadcast: params.onSettlementBroadcast });

    try {
      setOpBusy(`Approve a temporary advance of ${formatBalance(fundLamports, 9)} SOL in your wallet. Unused SOL returns after network costs.`);
      const fundSig = await signAndSendWithExtension(
        [buildSystemTransferIx({ from: connectedPubkey, to: burner.publicKey, lamports: fundLamports })],
        {
          onBeforeBroadcast: async (lastValidBlockHeight) => {
            const adv = await guardedVaultWrite(DIRECT_BURNER_LOCK_NAME, () =>
              advanceDirectBurnerPreBroadcast(
                getVaultStorage(),
                curRec,
                { fundingSubmitted: true, fundingSubmittedAtMs: Date.now(), fundingLastValidBlockHeight: lastValidBlockHeight },
                AUDREN.programId,
              ),
            );
            if (!adv.ok) throw new Error("Nothing was sent: the record that keeps this payment's temporary key was removed or changed in another tab. Start the payment again.");
            curRec = adv.saved;
          },
          // The user may have taken a while to answer the wallet's prompt: the wait for the transaction starts now.
          onSignature: (sig) => {
            setOpBusy("Confirming the temporary advance on Solana…");
            return record({ fundingSignature: sig, fundingSubmittedAtMs: Date.now() });
          },
          onConfirmed: (slot) => record({ fundedSlot: slot }),
          validUntilSlot: params.validUntilSlot,
        },
      );

      const sigs: string[] = [fundSig];
      const confirmed = (tx: { signature: string; slot: number }) => {
        sigs.push(tx.signature);
        lastSlot = tx.slot;
      };
      // The settling transaction is signed here, so its last valid block height is recorded before it is sent. A
      // refusal over a stale nullifier witness is answered with a replacement while the proof is valid.
      const broadcastSettlement = (
        build: (retry: boolean) => Promise<SolanaInstruction[]>,
        config: Parameters<typeof buildAndSignV1Transaction>[0]["config"],
        validUntilSlot: bigint | undefined,
      ) =>
        settleSelfPaidSpend({
          rpc, gate, signer: burner, build, config, validUntilSlot,
          onRetry: () => setOpBusy("Another payment changed the ledger first. Settling again with your verified proof…"),
        });
      // Spends of others that wait to be written into the nullifier tree take the room this spend needs. There are
      // normally none. Somebody else may write them first, so a failure here says nothing about the payment.
      const foldWaiting = async (live: AudrenLedgerState) => {
        const folds = buildFoldInstructions({ programId: AUDREN.programId, epoch: 0, imt: live.imt, nullifiers: params.spend?.nullifiers ?? [], maxDataBytes: 3_600 });
        if (folds.length === 0) return;
        await rpc
          .sendAndConfirmV1({ feePayer: burner, instructions: folds, config: { computeUnitLimit: 1_400_000, priorityFeeLamports: 1_000n } })
          .then(confirmed, () => {});
      };
      const runSteps = async (steps: readonly SelfPayStep[]) => {
        for (const step of steps) {
          if (step.label) setOpBusy(step.label);
          confirmed(
            await rpc.sendAndConfirmV1({
              feePayer: burner,
              instructions: step.instructions,
              config: { computeUnitLimit: step.computeUnitLimit, priorityFeeLamports: 2_000n },
            }),
          );
        }
      };
      if (params.setupIxs) {
        const setups = await params.setupIxs(burner.publicKey);
        if (setups.length > 0) {
          confirmed(
            await rpc.sendAndConfirmV1({
              feePayer: burner,
              instructions: setups,
              config: { computeUnitLimit: 300_000, priorityFeeLamports: 1_000n },
            }),
          );
        }
      }
      if (plan.chunks.length > 0) await gate.beforeProofBytes();
      for (const [index, ch] of plan.chunks.entries()) {
        setOpBusy(`Sending proof to Solana · part ${index + 1} of ${plan.chunks.length}…`);
        confirmed(
          await rpc.sendAndConfirmV1({
            feePayer: burner,
            instructions: [
              ixWriteProofChunk({
                programId: AUDREN.programId,
                authority: burner.publicKey,
                nonce,
                offset: ch.offset,
                totalLen: bufTotalLen,
                chunk: ch.data,
              }),
            ],
            config: { computeUnitLimit: 100_000, priorityFeeLamports: 1_000n },
          }),
        );
      }

      if (params.resumable) {
        setOpBusy("Verifying 2-note proof (step 1 of 2)…");
        const { instruction: startIx, proofStateAddress } = params.resumable.buildStartIx(burner.publicKey, bufAddr, nonce);
        confirmed(
          await rpc.sendAndConfirmV1({
            feePayer: burner,
            instructions: [startIx],
            config: {
              computeUnitLimit: 1_350_000,
              priorityFeeLamports: 2_000n,
              heapSize: 262_144,
            },
          }),
        );

        setOpBusy("Settling 2-note spend (step 2 of 2) & refunding temporary rent…");
        const stateExpiry = lastSlot === undefined ? undefined : BigInt(lastSlot) + PROOF_STATE_TTL_SLOTS;
        const { validUntilSlot } = params;
        confirmed(
          await broadcastSettlement(
            async () => {
              const live = await syncLedger();
              await foldWaiting(live);
              return [params.resumable!.buildFinishIx(burner.publicKey, bufAddr, proofStateAddress, live)];
            },
            { computeUnitLimit: 1_050_000, priorityFeeLamports: 2_000n, heapSize: 262_144 },
            stateExpiry !== undefined && validUntilSlot !== undefined && validUntilSlot < stateExpiry ? validUntilSlot : stateExpiry,
          ),
        );
      } else if (params.buildSettlementIx) {
        setOpBusy("Confirming the transaction on Solana…");
        const buildSettlementIx = params.buildSettlementIx;
        confirmed(
          await broadcastSettlement(
            async (retry) => {
              const live = retry ? await syncLedger() : params.spend?.ledger;
              if (live) await foldWaiting(live);
              return [await buildSettlementIx(burner.publicKey, needsBuf ? bufAddr : null, plan.inlineTail, live)];
            },
            {
              computeUnitLimit: params.computeUnitLimit ?? 1_400_000,
              priorityFeeLamports: 2_000n,
              heapSize: params.heapSize ?? (needsBuf ? 262_144 : undefined),
            },
            params.validUntilSlot,
          ),
        );
      }

      if (params.postSettleSteps) {
        try {
          await runSteps(await params.postSettleSteps(burner.publicKey));
        } catch (stepError) {
          for (let attempt = 0; params.undoSteps && attempt < UNDO_TRIES; attempt++) {
            const undone = await params.undoSteps(burner.publicKey).then(runSteps).then(() => true, () => false);
            if (undone) break;
          }
          throw stepError;
        }
      }

      // The payment is confirmed. What the temporary signer has left, its refunded rent included, goes back to the wallet.
      setOpBusy("Returning unused SOL to your wallet…");
      const recovery = await returnDirectBurnerSol(curRec, burner, lastSlot);
      if (recovery?.sweepSignature) {
        setDirectReturn({
          fundingSignature: fundSig, advance: fundLamports,
          returned: recovery.sweptLamports, sweepSignature: recovery.sweepSignature,
        });
      }
      return sigs;
    } catch (err) {
      if (!curRec.fundingSubmitted || (err as { __audrenWalletPromptRejected?: boolean })?.__audrenWalletPromptRejected) {
        // No SOL was sent to this signer, so its record goes and the next payment can start.
        await withDirectBurnerLock(() => removeDirectBurnerIfMatches(getVaultStorage(), curRec, AUDREN.programId));
        setPendingBurner(null);
      } else {
        // A wallet that sent the funding itself without naming it may have done so just now, however long ago it was asked.
        if (!curRec.fundingSignature && curRec.fundingLastValidBlockHeight === undefined) await record({ fundingSubmittedAtMs: currentTimestampMs() });
        await returnDirectBurnerSol(curRec, burner, lastSlot);
      }
      throw err;
    } finally {
      directFlowRunningRef.current = false;
      openBurnerRef.current = null;
      session.release();
    }
  }

  /**
   * Unified zero-conjecture spend dispatcher:
   * - `SUITE_1IN_UNION`: single-stage `0x04 SpendMasp` via Gateway (`kind: "spend"`) or Direct Self-Pay.
   * - `SUITE_2IN_UNION`: 2-stage resumable `0x13 StartResumableSpend` -> `0x14 FinishResumableSpend`
   *   via Gateway (`kind: "resumable_spend"`) or Direct Self-Pay (refreshing IMT witnesses live post-TX-A!).
   */
  async function submitVaultSpend(p: {
    opPrefix: string;
    suiteId: ProofSuiteId;
    freshLedger: AudrenLedgerState;
    proofBytes: Uint8Array;
    nf1: Uint8Array;
    nf2?: Uint8Array;
    cmChg?: DigestKb;
    cmBob?: DigestKb;
    pubAmount: bigint;
    relayerFee: bigint;
    assetKind: number;
    assetId: AssetIdKb;
    mint?: string;
    tokenProg?: string;
    recipient?: string;
    feeDest?: string;
    sb55?: { viewTag: Uint8Array; backup55: Uint8Array };
    bobCh55?: { viewTag: Uint8Array; memo55: Uint8Array };
    bobXwing?: Uint8Array;
    /** The one account allowed to submit the proof (see `bindProofSubmitter`). */
    boundRelayer: string;
    /** The temporary signer `boundRelayer` belongs to on the self-paid route; `null` on a gateway route. */
    directBurner: DirectBurnerSession | null;
    /** Every identifier of the party being paid; empty when the wallet pays itself. */
    recipientIds: readonly string[];
    /** Last slot at which the proof is valid. Set by the wallet on every spend. */
    validUntilSlot: bigint;
    /** Awaited before the proof leaves the browser and before each settling transaction is signed. A rejection stops the payment. */
    beforeSubmit?: () => Promise<void>;
    quoteId?: string;
    ensureAtas?: GatewayEnsureAtaSpec[];
    directSetupIxs?: (payer: string) => SolanaInstruction[];
    gatewayLabel: string;
    directLabel: string;
    /** Amount the user is moving, and the asset it (and any relay fee) is taken from. */
    intendedAmount: bigint;
    feeAsset: FeeAsset;
    /** Token the gateway said its fee is quoted in. */
    feeMint?: string;
    /** Short description used in messages about this spend, e.g. "Private payment of 5 USDC". */
    label: string;
    /** Identity of the payment (see `spendIntentKey`): only the same payment may reuse a note that is still unresolved. */
    intentKey: string;
    /** What has to be done once it is known how the payment ended. */
    followUps?: FollowUp[];
  }): Promise<VaultSpendResult> {
    // A custom route without a usable gateway never falls through to another route.
    assertSubmissionRouteReady();
    const viaGateway = Boolean(gatewayClient) && !p.directBurner;
    if (!viaGateway && !p.directBurner) throw new Error("No route is ready to submit this payment.");
    /**
     * Hands the proof to `send` through the one settlement path: fee gate, guard against unresolved
     * earlier payments, durable record, then the outcome read from Solana (this proof's own outputs).
     */
    const settle = async (
      send: (handOff: SpendHandOff) => Promise<{ status: string; signatures: string[] }>,
    ): Promise<VaultSpendResult> => {
      const settled = await relayAndSettleSpend(settlementDeps(), {
        assertFeeAllowed: () => {
          if (viaGateway) {
            requireFeeAllowed({ feeAtomic: p.relayerFee, feeMint: p.feeMint, asset: p.feeAsset, amountAtomic: p.intendedAmount });
          } else if (p.relayerFee !== 0n) {
            throw new Error("A relay fee can only be paid through a gateway.");
          }
        },
        nullifiersHex: (p.nf2 ? [p.nf1, p.nf2] : [p.nf1]).map(recordHex),
        intentKey: p.intentKey,
        recipientIds: p.recipientIds,
        signerBound: !viaGateway,
        outputCommitmentsHex: [p.cmChg, p.cmBob].flatMap((cm) => (cm ? [recordHex(digestToBytes(cm))] : [])),
        ...(p.recipient ? { pays: { to: p.recipient, amount: p.pubAmount.toString() } } : {}),
        sinceNfCount: p.freshLedger.pool.nfCount,
        sinceNextSeq: p.freshLedger.pool.nextSeq,
        validUntilSlot: p.validUntilSlot,
        label: p.label,
        viaGateway,
        followUps: p.followUps,
        send: async (handOff) => {
          await p.beforeSubmit?.();
          return send(handOff);
        },
        describeFailure: explainOperationError,
      });
      spendSettled.current = true;
      if (settled.outcome === "open" || settled.outcome === "not_paid" || (settled.outcome === "unattributable" && settled.refused)) {
        await pointToNotices();
        return { paid: null, sent: settled.outcome === "open" && settled.accepted };
      }
      if (settled.outcome === "earlier_landed") {
        showEarlierLanded(settled);
        await refreshWallet({ force: true });
        return { paid: null, sent: true };
      }
      return {
        paid: {
          id: settled.id,
          ...(settled.outcome === "landed"
            ? { proven: true, signatures: settled.signatures, namedByGateway: settled.namedByGateway }
            : { proven: false, signatures: [] }),
        },
        sent: true,
      };
    };
    const is2In = p.suiteId === SUITE_2IN_UNION;
    const useCheckpoint = Boolean(
      p.freshLedger.checkpointRing?.entries.some((e) => e.seq === p.freshLedger.pool.nextSeq),
    );
    const nOut = (p.cmChg ? 1 : 0) + (p.cmBob ? 1 : 0);
    const memoCount = (p.sb55 ? 1 : 0) + (p.bobCh55 ? 1 : 0);
    const memoPage1 = memoCount > 0 ? p.freshLedger.config.activeMemoPage : undefined;
    const ctPage = p.bobXwing ? p.freshLedger.config.activeCtPage : undefined;
    const isDirectPath = !viaGateway;

    // Inspect live active page occupancy for rollover (`memoPage2` at 127/128) & Direct Self-Pay page/nullifier/shard peak rent
    let memoPage2: number | undefined;
    const directPageInits: Array<(payer: string) => SolanaInstruction> = [];
    const directInitAccountSizes: number[] = [];
    if (memoCount > 0 || isDirectPath) {
      const leafCurId = p.freshLedger.pool.nextSeq >>> 8;
      const leafEndId = nOut > 0 ? (p.freshLedger.pool.nextSeq + nOut - 1) >>> 8 : leafCurId;
      const leafNeedIds = isDirectPath && nOut > 0 ? Array.from(new Set([leafCurId, leafEndId])) : [];
      const nfCurId = p.freshLedger.pool.nfCount >>> 8;
      const nfEndId = (p.freshLedger.pool.nfCount + (is2In ? 1 : 0)) >>> 8;
      const nfNeedIds = isDirectPath ? Array.from(new Set([nfCurId, nfEndId])) : [];
      // Rent for a nullifier shard that has no account yet is decided from the synced ledger (a shard account
      // exists once it holds a nullifier). Asking the RPC for the shard would name the note about to be spent.
      const newShards = isDirectPath ? p.freshLedger.imt.countNewShards(p.nf2 ? [p.nf1, p.nf2] : [p.nf1]) : 0;
      for (let i = 0; i < newShards; i++) directInitAccountSizes.push(IMT_SHARD_SIZE);
      const probeKeys: string[] = [
        ...leafNeedIds.map((id) => leafPagePda(AUDREN.programId, 0, id).address),
        ...(memoPage1 !== undefined
          ? [
              memoPagePda(AUDREN.programId, 0, memoPage1).address,
              memoPagePda(AUDREN.programId, 0, memoPage1 + 1).address,
            ]
          : []),
        ...(ctPage !== undefined
          ? [
              ctPagePda(AUDREN.programId, 0, ctPage).address,
              ctPagePda(AUDREN.programId, 0, ctPage + 1).address,
            ]
          : []),
        ...nfNeedIds.map((id) => nfPagePda(AUDREN.programId, 0, id).address),
      ];
      if (probeKeys.length > 0) {
        const probeInfos = await rpc.getMultipleAccounts(probeKeys, "confirmed").catch(() => null);
        if (probeInfos) {
          let cursor = 0;
          for (const id of leafNeedIds) {
            if (!probeInfos[cursor]) {
              directPageInits.push((payer) => ixInitLeafPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: id }));
              directInitAccountSizes.push(8_256);
            }
            cursor++;
          }
          if (memoPage1 !== undefined) {
            const mp1Info = probeInfos[cursor++];
            const mp2Info = probeInfos[cursor++];
            const mp1Count =
              mp1Info && mp1Info.length >= 18
                ? new DataView(mp1Info.buffer, mp1Info.byteOffset, mp1Info.byteLength).getUint16(16, true)
                : 0;
            if (isDirectPath && !mp1Info) {
              directPageInits.push((payer) =>
                ixInitCompactMemoPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: memoPage1 }),
              );
              directInitAccountSizes.push(8_256);
            }
            if (mp1Count + memoCount > COMPACT_MEMO_CAP) {
              memoPage2 = memoPage1 + 1;
              if (isDirectPath && !mp2Info) {
                directPageInits.push((payer) =>
                  ixInitCompactMemoPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: memoPage1 + 1 }),
                );
                directInitAccountSizes.push(8_256);
              }
            }
          }
          if (ctPage !== undefined) {
            const ct1Info = probeInfos[cursor++];
            const ct2Info = probeInfos[cursor++];
            const writeOff =
              ct1Info && ct1Info.length >= 18
                ? new DataView(ct1Info.buffer, ct1Info.byteOffset, ct1Info.byteLength).getUint16(16, true)
                : 0;
            if (isDirectPath && !ct1Info) {
              directPageInits.push((payer) =>
                ixInitCiphertextPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: ctPage }),
              );
              directInitAccountSizes.push(9_600);
            }
            if (isDirectPath && ct1Info && writeOff + CT_REC_HDR + STEALTH_XWING_MAIL_LEN > CT_PAGE_SIZE && !ct2Info) {
              directPageInits.push((payer) =>
                ixInitCiphertextPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: ctPage + 1 }),
              );
              directInitAccountSizes.push(9_600);
            }
          }
          for (let i = 0; i < nfNeedIds.length; i++) {
            if (!probeInfos[cursor++]) directInitAccountSizes.push(8_256);
          }
        } else if (isDirectPath) {
          // If the page probe fails, budget one NullifierPage per input so a page rollover is never underfunded.
          for (let i = 0; i < nfNeedIds.length; i++) directInitAccountSizes.push(8_256);
        }
      }
    }

    if (isDirectPath && p.directSetupIxs) {
      // Account for ATA creation rent if caller supplies setup instructions (e.g. exit recipient ATA).
      directInitAccountSizes.push(165);
    }

    const mergedDirectSetupIxs =
      p.directSetupIxs || directPageInits.length > 0
        ? (payer: string) => [
            ...directPageInits.map((fn) => fn(payer)),
            ...(p.directSetupIxs ? p.directSetupIxs(payer) : []),
          ]
        : undefined;

    const beforeSettling = async (handOff: SpendHandOff, tx: SettlingTx) => {
      await p.beforeSubmit?.();
      await handOff.settling(tx);
    };

    if (!is2In) {
      // The proof stays bound to `freshLedger`; the nullifier witness and the pages follow `live`.
      const build1In = (payer: string, proofBufAddr: string | null, proofInline: Uint8Array, live = p.freshLedger) => {
        const livePage1 = memoCount > 0 ? live.config.activeMemoPage : undefined;
        return ixSpendMasp({
          programId: AUDREN.programId,
          payer,
          epoch: 0,
          suiteId: SUITE_1IN_UNION,
          targetSeq: p.freshLedger.pool.nextSeq,
          useCheckpoint,
          liveNextSeq: live.pool.nextSeq,
          liveNfCount: live.pool.nfCount,
          nf1: p.nf1,
          imtWit1: live.imt.buildWitness(p.nf1),
          cmChg: p.cmChg,
          cmBob: p.cmBob,
          pubAmount: p.pubAmount,
          relayerFee: p.relayerFee,
          assetKind: p.assetKind,
          assetId: p.assetId,
          mint: p.mint,
          tokenProg: p.tokenProg,
          recipient: p.recipient,
          feeDest: p.feeDest,
          sb55: p.sb55,
          bobCh55: p.bobCh55,
          bobXwing: p.bobXwing,
          memoPage1: livePage1,
          memoPage2: livePage1 === memoPage1 ? memoPage2 : undefined,
          ctPage: p.bobXwing ? live.config.activeCtPage : undefined,
          proofBuf: proofBufAddr ? { address: proofBufAddr, autoClose: true } : undefined,
          proofInline,
          boundRelayer: p.boundRelayer,
          validUntilSlot: p.validUntilSlot,
        });
      };

      if (gatewayClient && viaGateway) {
        setOpBusy(p.gatewayLabel);
        const placeholderBuf = proofBufPda(AUDREN.programId, p.boundRelayer, 0n).address;
        return settle(
          sendSpendThroughGateway(gatewayClient, async (retry) => {
            const settleIx = build1In(p.boundRelayer, placeholderBuf, new Uint8Array(0), retry ? await syncLedger() : undefined);
            return {
              operationId: createOperationId(p.opPrefix),
              kind: "spend",
              suiteId: SUITE_1IN_UNION,
              proofBase64: bytesToBase64(p.proofBytes),
              settlementIxBase64: bytesToBase64(settleIx.data),
              settlementAccounts: settleIx.keys,
              computeUnitLimit: 1_400_000,
              ensureAtas: p.ensureAtas,
              quoteId: p.quoteId,
            };
          }),
        );
      }

      setOpBusy(p.directLabel);
      return settle(async (handOff) => ({
        status: "confirmed",
        signatures: await executeDirectSelfPay({
          session: p.directBurner ?? undefined,
          proofBytes: p.proofBytes,
          setupIxs: mergedDirectSetupIxs,
          spend: { nullifiers: [p.nf1], ledger: p.freshLedger },
          buildSettlementIx: build1In,
          computeUnitLimit: 1_400_000,
          extraAccountDataSizes: directInitAccountSizes,
          extraTxCount: mergedDirectSetupIxs ? 1 : 0,
          onProofPublish: () => handOff.leaving(),
          onSettlementBroadcast: (tx) => beforeSettling(handOff, tx),
          validUntilSlot: p.validUntilSlot,
        }),
      }));
    }

    // Zero-conjecture 2-input spend (`SUITE_2IN_UNION`): 2-Stage Resumable Verification (`0x13` -> `0x14`)!
    const buildStart = (payer: string, proofBufAddr: string, pstateNonce: bigint) =>
      ixStartResumableSpend({
        programId: AUDREN.programId,
        payer,
        epoch: 0,
        suiteId: SUITE_2IN_UNION,
        pstateNonce,
        targetSeq: p.freshLedger.pool.nextSeq,
        useCheckpoint,
        nf1: p.nf1,
        nf2: p.nf2!,
        cmChg: p.cmChg,
        cmBob: p.cmBob,
        pubAmount: p.pubAmount,
        relayerFee: p.relayerFee,
        assetId: p.assetId,
        recipient: p.recipient,
        feeDest: p.feeDest,
        sb55: p.sb55,
        bobCh55: p.bobCh55,
        bobXwing: p.bobXwing,
        proofBuf: proofBufAddr,
        boundRelayer: p.boundRelayer,
        validUntilSlot: p.validUntilSlot,
        ttlSlots: PROOF_STATE_TTL_SLOTS,
      });

    const buildFinishWithLedger = (
      payer: string,
      proofBufAddr: string,
      proofStateAddr: string,
      finLedger: AudrenLedgerState,
    ) => {
      const finMemo1 = p.sb55 || p.bobCh55 ? finLedger.config.activeMemoPage : undefined;
      return ixFinishResumableSpend({
        programId: AUDREN.programId,
        payer,
        epoch: 0,
        suiteId: SUITE_2IN_UNION,
        proofState: proofStateAddr,
        proofBuf: proofBufAddr,
        autoCloseProof: true,
        liveNextSeq: finLedger.pool.nextSeq,
        liveNfCount: finLedger.pool.nfCount,
        nf1: p.nf1,
        imtWit1: finLedger.imt.buildWitness(p.nf1),
        nf2: { nf: p.nf2!, imtWit: finLedger.imt.buildWitness(p.nf2!) },
        hasChg: Boolean(p.cmChg),
        hasBob: Boolean(p.cmBob),
        pubAmount: p.pubAmount,
        relayerFee: p.relayerFee,
        assetKind: p.assetKind,
        assetId: p.assetId,
        mint: p.mint,
        tokenProg: p.tokenProg,
        recipient: p.recipient,
        feeDest: p.feeDest,
        sb55: p.sb55,
        bobCh55: p.bobCh55,
        bobXwing: p.bobXwing,
        memoPage1: finMemo1,
        memoPage2: finMemo1 === memoPage1 ? memoPage2 : undefined,
        ctPage: p.bobXwing ? finLedger.config.activeCtPage : undefined,
      });
    };

    if (gatewayClient && viaGateway) {
      setOpBusy(p.gatewayLabel);
      const placeholderBuf = proofBufPda(AUDREN.programId, p.boundRelayer, 0n).address;
      const { instruction: startIx, proofStateAddress: placeholderPs } = buildStart(p.boundRelayer, placeholderBuf, 0n);
      return settle(
        sendSpendThroughGateway(gatewayClient, async (retry) => {
          const finishIx = buildFinishWithLedger(p.boundRelayer, placeholderBuf, placeholderPs, retry ? await syncLedger() : p.freshLedger);
          return {
            operationId: createOperationId(p.opPrefix),
            kind: "resumable_spend",
            suiteId: SUITE_2IN_UNION,
            proofBase64: bytesToBase64(p.proofBytes),
            startIxBase64: bytesToBase64(startIx.data),
            startAccounts: startIx.keys,
            settlementIxBase64: bytesToBase64(finishIx.data),
            settlementAccounts: finishIx.keys,
            computeUnitLimit: 1_050_000,
            ensureAtas: p.ensureAtas,
            quoteId: p.quoteId,
          };
        }),
      );
    }

    setOpBusy(p.directLabel);
    return settle(async (handOff) => ({
        status: "confirmed",
        signatures: await executeDirectSelfPay({
          session: p.directBurner ?? undefined,
          proofBytes: p.proofBytes,
          setupIxs: mergedDirectSetupIxs,
          spend: { nullifiers: [p.nf1, p.nf2!], ledger: p.freshLedger },
          extraAccountDataSizes: directInitAccountSizes,
          extraTxCount: mergedDirectSetupIxs ? 1 : 0,
          onProofPublish: () => handOff.leaving(),
          onSettlementBroadcast: (tx) => beforeSettling(handOff, tx),
          validUntilSlot: p.validUntilSlot,
          resumable: {
            buildStartIx: (payer, bufAddr, pstateNonce) => buildStart(payer, bufAddr, pstateNonce),
            buildFinishIx: buildFinishWithLedger,
          },
        }),
    }));
  }

  async function handleRecoverPendingBurner() {
    if (!pendingBurner) return;
    if (pendingBurner.cluster !== cluster) {
      setOpError(`This Direct Self-Pay session belongs to ${pendingBurner.cluster}. Switch network to ${pendingBurner.cluster} before recovering.`);
      return;
    }
    setOpBusy("Recovering temporary Direct Self-Pay SOL & closing temporary buffers…");
    setOpError(null);
    try {
      const done = await runIfFree(directPaymentLock(pendingBurner.pubkey), () =>
        recoverDirectBurner({
          rpc,
          entry: pendingBurner,
          burnerSigner: createEd25519Signer(hexToBytes(pendingBurner.secretHex)),
          storage: getVaultStorage(),
          programId: AUDREN.programId,
        }),
      );
      if (!done) return setOpError(PAYMENT_RUNS_ELSEWHERE);
      const res = done.value;
      if (res.sweptLamports > 0n) {
        setOpSuccess({
          title: "Recovered temporary Direct Self-Pay SOL",
          signatures: res.sweepSignature ? [res.sweepSignature] : [],
          detail: `Returned ${formatBalance(res.sweptLamports, 9)} SOL to ${shortMintLabel(pendingBurner.owner)}, the wallet that paid it.`,
        });
      }
      if (res.sweptLamports > 0n && (res.cleared.status === "cooldown_active" || res.cleared.status === "blockhash_still_valid")) {
        // The SOL is back. The key is kept for what could still arrive, and a later sync forgets it.
        setPendingBurner({ ...pendingBurner, held: null });
      } else {
        showBurnerClearOutcome(res.cleared);
      }
    } catch (e) {
      setOpError(explainOperationError(e));
    } finally {
      setOpBusy(null);
    }
  }

  async function handleClearEmptyBurner() {
    if (!pendingBurner) return;
    if (pendingBurner.cluster !== cluster) {
      setOpError(`This Direct Self-Pay session belongs to ${pendingBurner.cluster}. Switch network to ${pendingBurner.cluster} first.`);
      return;
    }
    const done = await runIfFree(directPaymentLock(pendingBurner.pubkey), () =>
      safelyClearEmptyDirectBurner({ rpc, entry: pendingBurner, storage: getVaultStorage(), programId: AUDREN.programId }),
    );
    setOpError(done ? null : PAYMENT_RUNS_ELSEWHERE);
    if (done) showBurnerClearOutcome(done.value);
  }

  /** Drops the recovery banner of a session that is finished, or says why it stays. */
  function showBurnerClearOutcome(out: ClearEmptyOutcome) {
    if (out.status === "cleared") {
      setPendingBurner(null);
    } else if (out.status === "cooldown_active" && !pendingBurner?.fundingSubmitted) {
      setOpError(`This session was opened a moment ago, and its payment may still need it. Try again in ${out.waitSeconds} seconds.`);
    } else if (out.status === "cooldown_active" || out.status === "blockhash_still_valid") {
      const minutes = Math.ceil((out.status === "cooldown_active" ? out.waitSeconds : out.blocksRemaining * SLOT_SECONDS) / 60);
      setOpError(
        `The SOL your wallet sent to this session may still arrive in the next ${minutes === 1 ? "minute" : `${minutes} minutes`}, so its key is kept. When the SOL shows here, Recover SOL returns it.`,
      );
    } else if (out.status === "still_has_funds") {
      setOpError("Temporary session still holds SOL or open temporary rent accounts — click Recover SOL instead.");
    } else if (out.status === "rpc_error") {
      setOpError(out.message);
    } else {
      setPendingBurner({ ...out.replacement, held: null });
      setOpError("Another tab changed the temporary session, so nothing was cleared. The current session is shown now.");
    }
  }

  // =========================================================================
  // Helpers: Custom Mint, Backup/Restore, Receiving Keys
  // =========================================================================

  function selectWalletAsset(assetKey: string) {
    mintSelectionSeq.current++;
    if (walletTab === "card" && assetKey === cardAssetKey) return;
    if (assetKey !== selectedAssetKey) {
      invalidateSwapQuote();
      setSelectedAssetKey(assetKey);
      setSendFeePreview(null);
      setLinkCreateFeePreview(null);
      setExitPreview(null);
      setExitPreviewCtx(null);
    }
    if (assetKey !== cardAssetKey && (walletTab === "card" || assetKey !== selectedAssetKey)) {
      showCard(null, assetKey);
    }
  }

  async function handleAddCustomMint(m: string, onReady?: (mint: string) => void): Promise<boolean> {
    const seq = ++mintSelectionSeq.current;
    const generation = mintAdditions.generation;
    const network = cluster === "devnet" ? "Devnet" : "Mainnet";
    let info;
    try {
      info = await rpc.getAccountInfo(m, "confirmed");
    } catch (error) {
      if (generation !== mintAdditions.generation || activeClusterRef.current !== cluster) return false;
      throw new Error(`Could not verify mint ${shortMintLabel(m)} on ${network}. ${explainOperationError(error)}`);
    }
    if (generation !== mintAdditions.generation || activeClusterRef.current !== cluster) return false;
    const validSplMintShape = info?.owner === SPL_TOKEN_PROGRAM_ID && info.data.length === 82;
    const validT22MintShape =
      info?.owner === TOKEN_2022_PROGRAM_ID &&
      (info.data.length === 82 || (info.data.length > 165 && info.data[165] === 1));
    if (!info || (!validSplMintShape && !validT22MintShape)) {
      throw new Error(`${shortMintLabel(m)} is not an SPL or Token-2022 mint on ${network}. Check the address or switch networks.`);
    }
    if (!parseMintAccountData(m, info.owner, info.data).initialized) {
      throw new Error(`${shortMintLabel(m)} is not an initialized token mint on ${network}.`);
    }
    // Do not tie successful discovery to a single RPC request. If the wallet
    // changes tabs, keep adding the token but leave the new tab's draft alone.
    const listing = mintAdditions.waitFor(m);
    setCustomMints((previous) => [...new Set([...previous, m])]);
    const result = await listing;
    if (result === "cancelled" || generation !== mintAdditions.generation || activeClusterRef.current !== cluster) return false;
    if (result === "missing") {
      throw new Error(`Could not load ${shortMintLabel(m)} on ${network}. Check your connection and try again.`);
    }
    if (seq === mintSelectionSeq.current) onReady?.(m);
    return true;
  }

  function addWalletMint(mint: string) {
    const revision = walletDraftRevision.current;
    return handleAddCustomMint(mint, (key) => {
      // A late addition belongs in the list, but must not reset a newer
      // amount, recipient or payment draft by changing its currency.
      if (revision !== walletDraftRevision.current) return;
      setAssetFilterQuery("");
      selectWalletAsset(key);
    });
  }

  /**
   * Lists this Vault's keys for the connected Solana address. The Solana wallet signs which keys are its own, and the
   * signature is checked here first: the program stores any signature, and senders refuse a wrong one.
   */
  async function handleRegisterReceivingKeys() {
    if (!wallet || !connectedPubkey) return;
    const unsavedSeed = unsavedSeedRefusal(seedState, "registering an address that others will pay");
    if (unsavedSeed) return setOpError(unsavedSeed);
    const inj = getInjectedWallet();
    const provider = inj?.provider;
    if (!provider?.signMessage) return setOpError(NO_SIGN_MESSAGE);
    // The registration is too large for the older transaction formats. Said before the user signs anything.
    if (standardSigner(inj!.name, connectedPubkey, cluster)?.signsV1 === false) return setOpError(WALLET_CANNOT_REGISTER);
    setOpBusy("Sign the message in your Solana wallet. It names your receiving keys and costs nothing…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const switched = accountSwitchRefusal(connectedPubkey, provider.publicKey?.toBase58() ?? null);
      if (switched) throw new AccountSwitchedError(switched);
      const keys = { owner: connectedPubkey, ownerPk: wallet.ownerPk, xwingPk: wallet.xwingPk, cluster, programId: AUDREN.programId };
      // Another tab, or this wallet on another device, may have changed the entry since it was read.
      const now = await readDirectoryState(rpc, { owner: connectedPubkey, keyId: wallet.keyId, programId: AUDREN.programId, cluster });
      setDirectoryState(now);
      if (now === "unknown") throw new Error("Could not read from Solana whether this address already has receiving keys. Nothing was sent. Try again.");
      if (now !== "none" && now !== "bad_signature") return setDirectoryReview(null);
      const signature = await signDirectoryEntry((message) => provider.signMessage!(message, "utf8"), keys).catch((err: unknown) => {
        throw isWalletPromptUserRejection(err) ? new WalletRequestCanceled(err) : err;
      });
      setOpBusy("Approve the registration in your Solana wallet…");
      const sig = await signAndSendWithExtension([ixRegisterStealthDir({ ...keys, signature })]).catch((err: unknown) => {
        throw err instanceof Error && err.message === WALLET_CANNOT_SIGN_V1 ? new Error(WALLET_CANNOT_REGISTER) : err;
      });
      setDirectoryState("registered");
      setDirectoryReview(null);
      setOpSuccess({
        title: "People can now pay your Solana address privately",
        signatures: [sig],
        // Named, because another account can be connected by the time this one is confirmed.
        detail: `Private payments to ${shortMintLabel(connectedPubkey)} arrive in this Vault. You can also share the short aud1… address, shown while that account is connected.`,
      });
    } catch (e) {
      reportOperationError(e);
    } finally {
      setOpBusy(null);
    }
  }

  /** Switches private payments to the connected Solana address off. The program never lets it be switched on again. */
  async function handleSwitchOffReceivingKeys() {
    if (!connectedPubkey) return;
    setOpBusy("Approve switching off in your Solana wallet…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const sig = await signAndSendWithExtension([ixRevokeStealthDir({ programId: AUDREN.programId, owner: connectedPubkey })]);
      setDirectoryState("off");
      setDirectoryReview(null);
      setOpSuccess({
        title: "Private payments to this Solana address are off for good",
        signatures: [sig],
        detail: `Nobody can pay ${shortMintLabel(connectedPubkey)} privately any more. Your Vault and its funds are unchanged. Your long audpq1… address keeps working.`,
      });
    } catch (e) {
      reportOperationError(e);
    } finally {
      setOpBusy(null);
    }
  }

  function assertSubmissionRouteReady() {
    if (submissionMode === "direct" && !connectedPubkey) {
      throw new WalletDraftError("Connect your Solana wallet first for Direct Self-Pay.");
    }
    if (!routeReady) {
      throw new Error(
        customGatewayDraft.trim() && !customGatewayDraftCheck.ok
          ? `Custom gateway address not accepted. ${customGatewayDraftCheck.reason}`
          : "Enter a custom gateway address above and press Enter, or switch to the Audren Gateway or Direct Self-Pay.",
      );
    }
  }

  async function resolveAndSetMaxSpendable(params: {
    asset: DiscoveredAsset & { assetId: AssetIdKb };
    setPreview: (next: SendFeePreviewRecord | null) => void;
    setAmount: (val: string) => void;
    kemCount: number;
    /** Private notes the payment creates when it leaves change, the change included. */
    nOut: NotesCreated;
  }) {
    if (!vaultBalanceReady || !routeReady || checkingSpendMax) return;
    const mySeq = ++maxResolveSeqRef.current;
    setSpendMax({});
    setOpError(null);
    const quoteMint = quoteMintForAsset(params.asset);
    const quoteGateway = gatewayClient && activeGatewayUrl ? { client: gatewayClient, url: activeGatewayUrl } : null;
    try {
      const res = await computeMaxSpendableWithFee({
        notes: recoveredNotes,
        assetId: params.asset.assetId,
        nOut: params.nOut,
        countNewShards: (spends) => newImtShardsOf(ledger, spends),
        fetchQuote: quoteGateway
          ? (suiteId, newImtShards, nOut) =>
              quoteGateway.client.quote(vaultQuoteRequest({ mint: quoteMint, suiteId, nOut, kemCount: params.kemCount, newImtShards }))
          : undefined,
      });
      if (mySeq !== maxResolveSeqRef.current) return;
      if (res.maxAmount <= 0n) {
        setSpendMax({ error: quoteGateway
          ? "No amount is available after the gateway fee. Try another route or add funds to your Vault."
          : "No notes are available to spend. Refresh your Vault or shield funds first." });
        return;
      }
      if (res.quote && quoteGateway) {
        params.setPreview(
          quotePreview(res.quote, {
            mint: quoteMint,
            kemCount: params.kemCount,
            nOut: res.nOut,
            suiteId: res.suiteId,
            newImtShards: res.newImtShards,
            gatewayUrl: quoteGateway.url,
            spends: res.spends,
          }),
        );
      }
      setSpendMax(null);
      params.setAmount(formatTokenAmount(res.maxAmount, params.asset.decimals, params.asset.decimals));
    } catch (err) {
      if (mySeq !== maxResolveSeqRef.current) return;
      setSpendMax({ error: `Max unavailable. ${explainOperationError(err)}` });
    }
  }

  async function handleExportEncryptedBackup() {
    if (!wallet || !seedHex || opBusy) return;
    clearRestoreChoice();
    const pwd = backupPassword.trim();
    if (pwd.length < 8) {
      setBackupError("Enter a backup passphrase of at least 8 characters.");
      return;
    }
    try {
      const walletPkHex = bytesToHex(digestToBytes(wallet.ownerPk));
      const storage = walletRecords();
      const walletReceiptsAllClusters = [
        ...loadOutgoingReceipts(storage, "mainnet-beta", walletPkHex),
        ...loadOutgoingReceipts(storage, "devnet", walletPkHex),
      ];
      const contactsByCluster = {
        "mainnet-beta": loadContacts(storage, "mainnet-beta").toJSON(),
        devnet: loadContacts(storage, "devnet").toJSON(),
      };
      const env = await encryptVaultBackup(
        {
          seedHex,
          // Contact channels belong to one network; they are stored per network under `contactsByCluster`.
          contacts: [],
          pendingOps: [],
          history: [],
          cardNextTap: exportCardTapFloors(walletStore()),
          permissionsState: {
            contactsByCluster,
            // Salts of first contacts whose payment left no change note, which the seed alone cannot find.
            contactSaltsByCluster: {
              "mainnet-beta": loadContactSalts(getRecordStore(), { cluster: "mainnet-beta", walletId: walletPkHex }),
              devnet: loadContactSalts(getRecordStore(), { cluster: "devnet", walletId: walletPkHex }),
            },
            // The seed does not find a closed Card, and SOL can still reach one.
            knownCardsByCluster: {
              "mainnet-beta": exportKnownCards(loadKnownCards(storage, { cluster: "mainnet-beta", programId: AUDREN.programId })),
              devnet: exportKnownCards(loadKnownCards(storage, { cluster: "devnet", programId: AUDREN.programId })),
            },
            bearerLinks: loadBearerLinks(storage),
            outgoingReceipts: walletReceiptsAllClusters,
          },
          createdAtMs: currentTimestampMs(),
        },
        pwd,
      );
      const blob = new Blob([JSON.stringify(env, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `audren-vault-backup-${currentTimestampMs()}.json`;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
      setOpSuccess({
        title: "Encrypted backup download requested",
        signatures: [],
        detail: "Check that the file was saved. It includes your recovery seed, contacts, unredeemed Claim Links and Spending Card tap counters.",
      });
    } catch (e) {
      setBackupError(explainOperationError(e));
    }
  }

  async function executeImportEncryptedBackup(file: File) {
    const pwd = backupPassword.trim();
    if (!pwd) {
      setBackupError("Enter your backup passphrase first before restoring the backup file.");
      return;
    }
    if (file.size > MAX_VAULT_BACKUP_BYTES) {
      setBackupError("This file is too large to be an Audren vault backup.");
      return;
    }
    try {
      const txt = await file.text();
      const payload = await decryptVaultBackup(txt, pwd).catch(() => null);
      if (!payload) {
        clearRestoreChoice();
        setBackupError("Couldn’t open this backup. Check the file and backup passphrase, then choose the file again. Your Vault is unchanged.");
        return;
      }
      const parsed = parseSeedHex(payload.seedHex);
      const cleanHex = bytesToHex(parsed);
      const sameSeed = cleanHex.toLowerCase() === seedHex.toLowerCase();
      // The backup's records are stored under the wallet the backup's seed derives, never under the one it replaces.
      const restoredWalletId = bytesToHex(digestToBytes(AudrenWallet.fromSeed(parsed).ownerPk));
      const warnings: string[] = [];

      // Acquire wallet-level restore-generation lock OUTERMOST (before vault lock and per-card locks)
      // so raw-seed/backup restoration never deadlocks against `storeSeedInVault` or `guardedVaultWrite`.
      const { persistedSeed, storage, cardRestore } = await runExclusive(
        walletRestoreGenLockName(restoredWalletId),
        async () => {
          const vaultStorage = await storageForRestoredSeed();
          const scoped = vaultStorage ? walletScopedStorage(vaultStorage, restoredWalletId) : null;
          // Advance & read back wallet-local restore generation BEFORE activating the restored seed so all
          // prior local Spending Card provenance (including cards omitted from older backups) is invalidated.
          startWalletRestore(scoped);
          const persisted = await storeSeedInVault(cleanHex);
          if (persisted) loadedSeedRef.current = cleanHex;
          const restoredCards = await restoreCardTapFloorsLocked(scoped, payload.cardNextTap, (cPda, fn) =>
            guardedVaultWrite(`audren-card-tap:${cPda}`, fn),
          );
          return { persistedSeed: persisted, storage: scoped, cardRestore: restoredCards };
        },
      );

      // With no vault the records are kept as long as this tab.
      const records = walletRecordStore(getRecordStore(), restoredWalletId);
      resetWalletScopedState();
      setSeedHex(cleanHex);
      if (sameSeed) setSeedRestoreNonce((n) => n + 1);
      setSeedPersisted(persistedSeed);
      const restoredItems: string[] = ["seed"];

      // Restore contacts strictly scoped by cluster so Devnet channels never cross into Mainnet
      const contactsPlan = planScopedBackupContactsRestore({ permissionsState: payload.permissionsState });
      let contactsRestoredAny = false;
      let contactsPersistFailed = false;
      for (const c of ["mainnet-beta", "devnet"] as const) {
        const list = contactsPlan.byCluster[c];
        if (!list) continue;
        if (list.length > 0) contactsRestoredAny = true;
        if (!restoreContacts(records, c, list) || !storage) contactsPersistFailed = true;
      }
      const keptSalts = (payload.permissionsState as { contactSaltsByCluster?: Record<string, unknown> } | undefined)?.contactSaltsByCluster;
      for (const c of ["mainnet-beta", "devnet"] as const) {
        if (!addContactSalts(getRecordStore(), { cluster: c, walletId: restoredWalletId }, keptSalts?.[c])) contactsPersistFailed = true;
      }
      if (contactsRestoredAny && !contactsPersistFailed) {
        restoredItems.push("network-scoped contacts");
      } else if (contactsPersistFailed) {
        warnings.push("browser storage blocked saving restored contacts");
      }

      if (cardRestore.failedFloors > 0) {
        warnings.push(
          `browser storage blocked saving ${cardRestore.failedFloors} of ${cardRestore.attemptedFloors} Spending Card counter(s) — restored Cards are reclaim-only; reclaim funds and open a fresh Card`,
        );
      } else if (cardRestore.attemptedFloors > 0) {
        restoredItems.push("Card counters (reclaim-only until replaced)");
      }
      const keptCards = (payload.permissionsState as { knownCardsByCluster?: Record<string, unknown> } | undefined)?.knownCardsByCluster;
      for (const c of ["mainnet-beta", "devnet"] as const) {
        if (!restoreKnownCards(records, { cluster: c, programId: AUDREN.programId }, keptCards?.[c])) {
          warnings.push("browser storage blocked saving the list of your closed Cards");
          break;
        }
      }
      const backupPermState = payload.permissionsState as
        | { bearerLinks?: SavedBearerLinkRecord[]; outgoingReceipts?: SavedOutgoingReceiptRecord[] }
        | undefined;
      if (Array.isArray(backupPermState?.bearerLinks) && backupPermState.bearerLinks.length > 0) {
        const mergedLinks = await mergeRestoredBearerLinksLocked(records, backupPermState.bearerLinks);
        if (mergedLinks.persisted && storage) {
          restoredItems.push("Claim Links");
        } else {
          warnings.push(`browser storage blocked saving restored Claim Links (${mergedLinks.error ?? "storage unavailable"})`);
        }
      }
      if (Array.isArray(backupPermState?.outgoingReceipts) && backupPermState.outgoingReceipts.length > 0) {
        let receiptsPersistFailed = false;
        for (const targetCluster of ["mainnet-beta", "devnet"] as const) {
          const incomingForCluster = backupPermState.outgoingReceipts.filter(
            (r) => r && r.cluster === targetCluster,
          );
          if (incomingForCluster.length > 0) {
            const existingOut = loadOutgoingReceipts(records, targetCluster);
            const saveRes = saveOutgoingReceipts(records, targetCluster, [...existingOut, ...incomingForCluster]);
            if (!saveRes.persisted || !storage) receiptsPersistFailed = true;
          }
        }
        if (receiptsPersistFailed) {
          warnings.push("browser storage blocked saving restored outgoing receipts");
        } else {
          restoredItems.push("outgoing receipts");
        }
      }
      // The lists of another wallet are read when it becomes the active one.
      if (sameSeed) readLists();
      clearRestoreChoice();
      setBackupPassword("");
      setImportSeedInput("");
      const restored = restoredSeedMessage(persistedSeed, "backup");
      setOpSuccess({
        title: persistedSeed && warnings.length > 0 ? "Vault restored, but not everything was stored" : restored.title,
        signatures: [],
        detail: `Restored ${restoredItems.join(", ")}.${restored.reload && ` ${restored.reload}`}${warnings.length > 0 ? ` Warnings: ${warnings.join("; ")}. Keep your backup file safe.` : ""} Syncing notes from Solana…`,
      });
    } catch (e) {
      setBackupError(explainOperationError(e));
    }
  }

  function clearRestoreChoice() {
    setBackupError(null);
    setPendingBackupFile(null);
    setConfirmOverwriteSeed(null);
  }

  // Selecting a file only stages a restore. A locked Vault also holds records
  // even though its seed is unavailable, and a new selection replaces the draft.
  function handleImportEncryptedBackup(file: File | null) {
    if (opBusy || vaultStorageStatus === "opening") return;
    clearRestoreChoice();
    if (!file) return;
    if (!backupPassword.trim()) {
      setBackupError("Enter the backup passphrase, then choose the backup file.");
      return;
    }
    if (file.size > MAX_VAULT_BACKUP_BYTES) {
      setBackupError("This file is too large to be an Audren vault backup.");
      return;
    }
    setImportSeedInput("");
    setPendingBackupFile(file);
    setConfirmOverwriteSeed("backup");
  }

  // =========================================================================
  // TAB 1: SHIELD / DEPOSIT (0x03 DepositMasp + auto 0x02 RegisterAssetVault)
  // =========================================================================

  /**
   * The accounts the next deposit writes to, and the most it can take from the connected wallet. SOL keeps 0.01
   * for fees, and the rent of each ledger page that is still missing, because the deposit has to open it.
   */
  async function readDepositAccounts(from: AudrenLedgerState, asset: NonNullable<typeof activeAsset>) {
    const leafPageId = from.pool.nextSeq >>> 8;
    const memoPageId = from.config.activeMemoPage;
    const [found, [lpInfo, mpInfo]] = await Promise.all([
      findAsset(rpc, { ...assetRef(asset), programId: AUDREN.programId, epoch: 0 }),
      rpc.getMultipleAccounts(
        [leafPagePda(AUDREN.programId, 0, leafPageId).address, memoPagePda(AUDREN.programId, 0, memoPageId).address],
        "confirmed",
      ),
    ]);
    if (found.vault && found.vault.depositAttester !== SYSTEM_PROGRAM_ID) {
      throw new Error(
        `This vault requires a co-signer (${shortHash(found.vault.depositAttester)}). Ask its operator for a co-signed deposit using the Audren SDK.`,
      );
    }
    const missingPages = [lpInfo, mpInfo].filter((info) => !info).length;
    const pageRent = missingPages > 0 ? BigInt(missingPages) * (await rpc.getMinimumBalanceForRentExemption(LEAF_PAGE_SIZE)) : 0n;
    const maxDeposit = shieldLimit(asset.canonicalPublicBalance, Boolean(asset.isNativeSol), pageRent);
    return { leafPageId, memoPageId, found, lpInfo, mpInfo, pageRent, maxDeposit };
  }

  /** The issuer fee of a deposit as Solana has it now. `live` is set when it can differ from the one on screen. */
  async function liveShieldFee(asset: NonNullable<typeof activeAsset>): Promise<TransferFee & { live?: IssuerFee }> {
    if (asset.isNativeSol) return { bps: 0 };
    if (asset.isToken2022) {
      const [info, current] = await Promise.all([rpc.getAccountInfo(asset.mint, "confirmed"), rpc.getEpochInfo("confirmed")]);
      if (!info) throw new Error("The token’s current transfer fee could not be checked. Refresh your wallet and try again.");
      const parsed = parseMintAccountData(asset.mint, info.owner, info.data, BigInt(current.epoch));
      if (parsed.unsupportedReason) throw new Error(`Token cannot be shielded: ${parsed.unsupportedReason}`);
      const { hasTransferFee, transferFeeBps, transferFeeMax, transferFeeEpochUnknown } = parsed;
      return { bps: hasTransferFee ? transferFeeBps ?? 0 : 0, max: transferFeeMax, live: { hasTransferFee, transferFeeBps, transferFeeMax, transferFeeEpochUnknown } };
    }
    return { bps: asset.hasTransferFee ? asset.transferFeeBps ?? 0 : 0, max: asset.transferFeeMax };
  }

  async function fillMaxDeposit() {
    if (!activeAsset || !ledger || opBusy || !shieldAvailable || checkingShieldMax) return;
    const request = ++maxResolveSeqRef.current;
    setOpError(null);
    setCheckingShieldMax(true);
    try {
      const [{ maxDeposit, found: { vault } }, fee] = await Promise.all([
        readDepositAccounts(ledger, activeAsset), liveShieldFee(activeAsset),
      ]);
      if (request !== maxResolveSeqRef.current) return;
      if (fee.live) rememberIssuerFee(activeAsset, fee.live);
      const max = maxShieldDebit(maxDeposit, vault, fee);
      if (max > 0n) {
        setDepositAmount(formatTokenAmount(max, activeAsset.decimals, activeAsset.decimals));
      } else if (!maxDeposit) {
        showDraftError("The next deposit needs more SOL for ledger storage and fees. Add SOL to your wallet before shielding.");
      } else if (vault && vault.minDeposit > netShieldCredit(maxDeposit, fee)) {
        showDraftError(`The minimum deposit after transfer fees is ${formatTokenAmount(vault.minDeposit, activeAsset.decimals)} ${tokenLabel(activeAsset)}. Add funds or choose another token.`);
      } else if (!netShieldCredit(maxDeposit, fee)) {
        showDraftError("The token’s transfer fee would consume the entire deposit. Choose another token.");
      } else {
        showDraftError("The vault has no room for a deposit of this size. Choose another token or check again later.");
      }
    } catch (e) {
      if (request === maxResolveSeqRef.current) showDraftError(explainOperationError(e));
    } finally {
      if (request === maxResolveSeqRef.current) setCheckingShieldMax(false);
    }
  }

  async function handleLiveDeposit() {
    if (!wallet || !connectedPubkey || !activeAsset || !ledger || !depositInput.amount || checkingShieldMax) return;
    maxResolveSeqRef.current += 1;
    const unsavedSeed = unsavedSeedRefusal(seedState, "shielding funds");
    if (unsavedSeed) return setOpError(unsavedSeed);
    let confirmedDeposit: { title: string; signatures: string[]; detail: string } | null = null;
    setOpBusy("Preparing shield transaction…");
    setOpError(null);
    setOpSuccess(null);
    try {
      if (activeAsset.unsupportedReason) {
        throw new WalletDraftError(`Token cannot be shielded: ${activeAsset.unsupportedReason}`);
      }
      if (activeAsset.balanceUnavailable) {
        throw new WalletDraftError("Wallet balance could not be verified on Solana RPC — retry sync before shielding.");
      }
      const grossAmount = parseStrictWebAmount(depositAmount, activeAsset.decimals);
      if (grossAmount <= 0n) throw new WalletDraftError("Enter an amount greater than 0.");
      const accounts = await readDepositAccounts(await syncLedger(), activeAsset);
      if (grossAmount > accounts.maxDeposit) {
        const available = `${formatBalance(accounts.maxDeposit, activeAsset.decimals)} ${tokenLabel(activeAsset)} available`;
        const hasSplitTokenAccounts = !activeAsset.isNativeSol && activeAsset.publicBalance > activeAsset.canonicalPublicBalance;
        throw new WalletDraftError(
          activeAsset.isNativeSol
            ? `Amount exceeds the SOL you can shield after transaction fees${accounts.pageRent > 0n ? " and the rent of the new ledger page this deposit opens" : ""} (${available}).`
            : hasSplitTokenAccounts
              ? `Amount exceeds your default ${tokenLabel(activeAsset)} token account balance (${available}).`
              : `Amount exceeds your wallet's ${tokenLabel(activeAsset)} balance (${available}).`,
        );
      }

      const isSol = Boolean(activeAsset.isNativeSol);
      const { leafPageId, memoPageId, lpInfo, mpInfo, found: { asset, assetId, vault: existingVault } } = accounts;

      const ixs: SolanaInstruction[] = [];
      if (!existingVault) {
        ixs.push(
          ixRegisterAssetVault({
            programId: AUDREN.programId,
            payerOrAuth: connectedPubkey,
            epoch: 0,
            asset,
            tokenProg: activeAsset.tokenProgram,
            allowFreezable: true,
          }),
        );
      }
      if (!lpInfo) {
        ixs.push(ixInitLeafPage({ programId: AUDREN.programId, payer: connectedPubkey, epoch: 0, pageId: leafPageId }));
      }
      if (!mpInfo) {
        ixs.push(ixInitCompactMemoPage({ programId: AUDREN.programId, payer: connectedPubkey, epoch: 0, pageId: memoPageId }));
      }

      const shieldFee = await liveShieldFee(activeAsset);
      if (shieldFee.live) requireShownIssuerFee(activeAsset, shieldFee.live, "Shield");
      const netCredit = netShieldCredit(grossAmount, shieldFee);
      if (netCredit <= 0n) throw new WalletDraftError("The token’s transfer fee would consume the entire deposit. Increase the amount or choose another token.");
      if (existingVault && existingVault.minDeposit > 0n && netCredit < existingVault.minDeposit) {
        throw new WalletDraftError(
          `Minimum deposit for ${tokenLabel(activeAsset)} is ${formatBalance(existingVault.minDeposit, activeAsset.decimals)} ${tokenLabel(activeAsset)}.`,
        );
      }
      if (existingVault && existingVault.vaultTvlCap > 0n && existingVault.trackedTvl + netCredit > existingVault.vaultTvlCap) {
        const remaining =
          existingVault.vaultTvlCap > existingVault.trackedTvl ? existingVault.vaultTvlCap - existingVault.trackedTvl : 0n;
        throw new WalletDraftError(
          `This deposit exceeds the Vault limit (${formatBalance(remaining, activeAsset.decimals)} ${tokenLabel(activeAsset)} remaining).`,
        );
      }

      const note = shieldNote(wallet, {
        isToken2022: Boolean(activeAsset.isToken2022),
        assetId,
        expectedCredit: netCredit,
        memoPageId,
      });
      const userAta = isSol
        ? undefined
        : associatedTokenAddress(connectedPubkey, activeAsset.mint, activeAsset.tokenProgram).address;

      ixs.push(
        ixDepositMasp({
          programId: AUDREN.programId,
          depositor: connectedPubkey,
          epoch: 0,
          asset,
          tokenProg: activeAsset.tokenProgram,
          userAta,
          grossAmount,
          leafPageId,
          ...note.deposit,
        }),
      );

      setOpBusy("Approve shield transaction in your wallet…");
      const sig = await signAndSendWithExtension(ixs, {
        onSignature: () => setOpBusy("Checking shield confirmation on Solana…"),
      });
      const shielded = (landed: { amount: bigint } | null) =>
        shieldMessage(landed, (amount) => `${formatTokenAmount(amount, activeAsset.decimals, activeAsset.decimals)} ${tokenLabel(activeAsset)}`);
      let message = shielded(null);
      setOpBusy("Shield confirmed on Solana. Refreshing your private balance…");
      confirmedDeposit = { title: message.title, signatures: [sig], detail: message.pending };
      setOpSuccess({ ...confirmedDeposit, detail: "Your Vault is reading the amount that arrived." });
      setDepositAmount("");
      if (!isSol) depositedAssetsRef.current.push({ cluster, asset });
      const postLedger =
        (await refreshWallet({ force: true })) ??
        (await syncLedger({ verifyTouchedShards: false }).catch(() => null));
      let depTxViewKey: string | undefined;
      let receiptSaved = false;
      if (postLedger) {
        const landed = note.find(postLedger);
        if (landed) {
          message = shielded(landed);
          const receipt = createPaymentReceipt({
            cluster,
            programId: AUDREN.programId,
            epoch: postLedger.epoch,
            globalPos: landed.globalPos,
            ownerPk: note.deposit.ownerPk,
            rho: note.deposit.rho,
            amount: landed.amount,
            asset,
            txSignature: sig,
          });
          depTxViewKey = encodeTxViewKey({ ...receipt, txSignature: undefined });
          const nextRec: SavedOutgoingReceiptRecord = {
            id: `dep:${postLedger.epoch}:${landed.globalPos}:${receipt.commitmentHex}`,
            walletOwnerPkHex: bytesToHex(digestToBytes(wallet.ownerPk)),
            cluster,
            receipt,
            symbol: tokenLabel(activeAsset),
            decimals: activeAsset.decimals,
            direction: "deposit",
            createdAtMs: currentTimestampMs(),
          };
          const res = saveOutgoingReceipts(walletRecords(), cluster, [...loadOutgoingReceipts(walletRecords(), cluster), nextRec]);
          receiptSaved = res.persisted && getVaultStorage() !== null;
          showOutgoingReceipts(res.saved);
        }
      }
      setOpSuccess({
        title: message.title,
        signatures: [sig],
        detail: depTxViewKey
          ? receiptSaved
            ? "Confirmed on Solana. Your Vault found the deposit and saved its receipt."
            : "Confirmed on Solana. This browser could not save the receipt. Copy the payment key below before leaving."
          : message.pending,
        txViewKey: depTxViewKey,
      });
    } catch (e) {
      if (confirmedDeposit) {
        setOpSuccess(confirmedDeposit);
      } else reportOperationError(e);
    } finally {
      setOpBusy(null);
    }
  }

  // =========================================================================
  // TAB 2: PRIVATE SEND / MERGE / BEARER LINK (0x04 SpendMasp)
  // =========================================================================

  async function handlePrivateSend(opts?: {
    bearerMode?: boolean;
    selfConsolidate?: boolean;
    amountOverride?: string;
  }) {
    if (!wallet || !activeAsset || !ledger) return;
    setOpError(null);
    setOpSuccess(null);
    setFeeBlock(null);
    setClaimLinkInstead(false);
    let confirmedSend: NonNullable<typeof opSuccess> | null = null;
    let savedBearerRec: SavedBearerLinkRecord | null = null;
    let broadcastAttempted = false;
    try {
      assertSubmissionRouteReady();

      // Synchronous client-side validation BEFORE syncing Solana state or requesting Gateway fee quotes.
      const preRawRecip = opts?.selfConsolidate ? "" : sendRecipient.trim();
      if (!opts?.bearerMode && !opts?.selfConsolidate) {
        if (!preRawRecip) {
          throw new WalletDraftError("Enter a recipient address (or open Manage balance below to combine your top 2 notes).");
        }
        if (
          !decodeFullAddress(preRawRecip) &&
          !decodeCompactAddress(preRawRecip) &&
          !isValidSolanaPubkey(preRawRecip)
        ) {
          throw new WalletDraftError("Enter an Audren address (audpq1… or aud1…) or a Solana address.");
        }
      }
      const preRawAmt = opts?.bearerMode ? (opts.amountOverride ?? linkAmount) : (opts?.amountOverride ?? sendAmount);
      const preRawInv = opts?.selfConsolidate ? "" : opts?.bearerMode ? linkInvRef : sendInvRef;
      if (!opts?.selfConsolidate) {
        const preAmt = parseStrictWebAmount(preRawAmt, activeAsset.decimals);
        if (preAmt <= 0n) {
          throw new WalletDraftError("Enter an amount greater than 0.");
        }
      }
      if (preRawInv.trim()) {
        normalizeInvRef(preRawInv.trim());
      }

      setOpBusy("Syncing pool state…");
      const freshLedger = await syncLedger();
      const rec = readVaultNotes(wallet, freshLedger);
      publishVaultRead(freshLedger, rec);
      if (!opts?.selfConsolidate) {
        const freshAssetBal = rec.unspent
          .filter((n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1])
          .reduce((sum, n) => sum + n.amount, 0n);
        const preAmt = parseStrictWebAmount(preRawAmt, activeAsset.decimals);
        if (preAmt > freshAssetBal) {
          throw new WalletDraftError(
            `Amount exceeds your shielded ${tokenLabel(activeAsset)} balance (${formatBalance(freshAssetBal, activeAsset.decimals)} ${tokenLabel(activeAsset)} available).${unfinishedScanHint(rec)}`,
          );
        }
      }

      const isSol = Boolean(activeAsset.isNativeSol);
      const assetKind = isSol
        ? ASSET_KIND.NATIVE_SOL
        : activeAsset.isToken2022
          ? ASSET_KIND.TOKEN_2022
          : ASSET_KIND.SPL_TOKEN;

      // Resolve recipient: audpq1..., aud1..., Solana address, bearer link, or self-split
      let bobOwnerPk = wallet.ownerPk;
      let bobXwingPk: Uint8Array | null = null;
      // The Solana address the recipient's directory entry is registered under, when the payment was resolved through it.
      let directoryOwnerAddress: string | null = null;
      let isThirdParty = false;
      let bearerLinkCreated: string | null = null;
      let bearerWalletObj: AudrenWallet | null = null;

      const rawRecip = opts?.selfConsolidate ? "" : sendRecipient.trim();
      if (opts?.bearerMode) {
        // Reserve deterministic cluster/epoch-scoped bearer link atomically AFTER quote & balance validation (before proving/broadcasting).
        isThirdParty = true;
      } else if (rawRecip.length > 0) {
        setOpBusy("Checking the recipient…");
        // A Solana or short address is looked up at submit only, because the lookup names the recipient to the RPC
        // provider. A long audpq1… address holds the keys itself and is not looked up.
        const keys = await lookupReceivingKeys(rawRecip, rpc, { cluster, programId: AUDREN.programId }).catch((err: unknown) => {
          if (!(err instanceof ReceivingKeysError)) throw err;
          setClaimLinkInstead(err.code === "NOT_REGISTERED" || err.code === "REVOKED");
          throw new WalletDraftError(err.message);
        });
        setResolvedRecipient({ recipient: rawRecip, ownerPk: keys.ownerPk, xwingPk: keys.xwingPk });
        bobOwnerPk = keys.ownerPk;
        bobXwingPk = keys.xwingPk;
        directoryOwnerAddress = keys.solanaOwner ?? null;
        isThirdParty = true;
      } else if (!opts?.selfConsolidate) {
        throw new WalletDraftError("Enter a recipient address (or open Manage balance below to combine your top 2 notes).");
      }

      const rawAmtInput = opts?.bearerMode ? (opts.amountOverride ?? linkAmount) : (opts?.amountOverride ?? sendAmount);
      const rawInvInput = opts?.selfConsolidate ? "" : opts?.bearerMode ? linkInvRef : sendInvRef;
      // Combining always spends the two largest notes.
      const topTwo = largestTwoNotes(rec.unspent, activeAsset.assetId);
      const topTwoSum = topTwo.reduce((sum, n) => sum + n.amount, 0n);
      const countNewShards = (spends: readonly RecoveredNote[]) => newImtShardsOf(freshLedger, spends);
      let targetAmt = opts?.selfConsolidate && !rawAmtInput.trim() ? topTwoSum : parseStrictWebAmount(rawAmtInput, activeAsset.decimals);
      const invRefBytes = rawInvInput.trim() ? normalizeInvRef(rawInvInput.trim()) : undefined;
      const bobPkHex = bytesToHex(digestToBytes(bobOwnerPk));
      const existingCh =
        isThirdParty && !opts?.bearerMode && bobXwingPk
          ? usableChannel({
              book: contactBook,
              wallet,
              recipientOwnerPk: bobOwnerPk,
              recipientXwingPk: bobXwingPk,
              ledger: freshLedger,
              scope: { cluster, programId: AUDREN.programId, epoch: 0 },
              salts: contactSalts(rec.notes, loadContactSalts(getRecordStore(), { cluster, walletId })),
            })
          : null;
      const needsXwing = Boolean(isThirdParty && !opts?.bearerMode && !existingCh && bobXwingPk);
      const sendQuoteMint = quoteMintForAsset(activeAsset);
      const activeFeePrev = opts?.selfConsolidate ? merge.preview : opts?.bearerMode ? linkCreateFeePreview : sendFeePreview;
      const feeActionLabel = opts?.bearerMode
        ? "Create claim link"
        : opts?.selfConsolidate
          ? "Combine notes"
          : "Send privately";

      // Quote Gateway fee & enforce explicit fee confirmation before broadcasting
      let relayerFee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let boundRelayer: string | undefined;
      let feeMint: string | undefined;
      /** The notes a gateway quoted for; without a gateway they are chosen for the amount alone. */
      let quoted: NoteSelectionResult | null = null;
      if (gatewayClient && activeGatewayUrl) {
        const kemCount = needsXwing ? 1 : 0;
        const forPayment = { mint: sendQuoteMint, kemCount, gatewayUrl: activeGatewayUrl };
        const shown = shownQuote({
          ...forPayment,
          preview: activeFeePrev,
          nOut: NOTES_CREATED.payment,
          nowMs: currentTimestampMs(),
          // Combining pays both notes, less the fee, back to this Vault.
          amount: opts?.selfConsolidate ? topTwoSum - (activeFeePrev?.feeLam ?? 0n) : targetAmt,
          notes: opts?.selfConsolidate ? topTwo : rec.unspent,
          countNewShards,
        });
        if (shown && (!opts?.selfConsolidate || (shown.spends.length === 2 && topTwoSum > shown.fee.feeLam))) {
          const gwInfo = await verifyGatewayInfo(gatewayClient);
          relayerFee = shown.fee.feeLam;
          feeDest = relayerFee > 0n ? shown.fee.feeAta : undefined;
          quoteId = shown.fee.quoteId;
          feeMint = shown.fee.feeMint;
          boundRelayer = gwInfo.feePayer;
          if (opts?.selfConsolidate) targetAmt = topTwoSum - relayerFee;
          quoted = selectionOf(shown.spends, targetAmt + relayerFee);
        } else {
          const quoteSpend = (suiteId: ProofSuiteId, newImtShards: number | undefined, nOut: NotesCreated) =>
            gatewayClient.quote(vaultQuoteRequest({ mint: sendQuoteMint, suiteId, nOut, kemCount, newImtShards }));
          const [gwInfo, resolved] = await Promise.all([
            verifyGatewayInfo(gatewayClient),
            opts?.selfConsolidate
              ? resolveMergeFeeQuote(topTwo, countNewShards, quoteSpend)
              : resolveSpendFeeQuote({
                  notes: rec.unspent,
                  assetId: activeAsset.assetId,
                  targetAmount: targetAmt,
                  nOut: NOTES_CREATED.payment,
                  countNewShards,
                  fetchQuote: quoteSpend,
                }),
          ]);
          const freshPreview = quotePreview(resolved.quote, {
            ...forPayment,
            nOut: resolved.nOut,
            suiteId: resolved.suiteId,
            newImtShards: resolved.newImtShards,
            spends: resolved.selection === null ? topTwo : resolved.selection.ok ? resolved.selection.selected : null,
          });
          const feeCheck = verifySendFeeConfirmation({
            preview: activeFeePrev,
            fresh: freshPreview,
            format: { decimals: activeAsset.decimals, symbol: tokenLabel(activeAsset) },
            actionLabel: feeActionLabel,
            nowMs: currentTimestampMs(),
          });
          if (feeCheck.status === "reconfirm") {
            if (opts?.selfConsolidate) merge.setPreview(freshPreview);
            else if (opts?.bearerMode) setLinkCreateFeePreview(freshPreview);
            else setSendFeePreview(freshPreview);
            showDraftError(feeCheck.reason);
            return;
          }
          relayerFee = freshPreview.feeLam;
          feeDest = relayerFee > 0n ? freshPreview.feeAta : undefined;
          quoteId = freshPreview.quoteId;
          boundRelayer = gwInfo.feePayer;
          feeMint = freshPreview.feeMint;
          if (opts?.selfConsolidate) {
            if (topTwoSum <= relayerFee) {
              throw new WalletDraftError("Combined top 2 notes do not exceed the current Gateway relay fee.");
            }
            targetAmt = topTwoSum - relayerFee;
          }
          quoted = resolved.selection ?? selectionOf(topTwo, targetAmt + relayerFee);
        }
      }

      if (targetAmt <= 0n) {
        throw new WalletDraftError("Enter an amount greater than 0.");
      }
      const sendFeeAsset = feeAssetOf(activeAsset);
      if (gatewayClient) {
        requireFeeAllowed({ feeAtomic: relayerFee, feeMint, asset: sendFeeAsset, amountAtomic: targetAmt });
      }

      const sel = quoted ?? selectSpendableNotes(rec.unspent, activeAsset.assetId, targetAmt + relayerFee);
      if (!sel.ok) {
        throw new WalletDraftError(
          sel.needsConsolidation
            ? "Balance spans 3+ small notes — open Manage balance below and click Combine top 2 notes first."
            : `Insufficient shielded balance to cover amount plus fee.${unfinishedScanHint(rec)}`,
        );
      }

      const n1 = sel.selected[0];
      const n2 = sel.selected.length === 2 ? sel.selected[1] : undefined;
      const suiteId: ProofSuiteId = n2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
      // Everything this recipient is known by, so that an unresolved payment to them by any route is found.
      const sendRecipientIds = isThirdParty && !opts?.bearerMode ? [bobPkHex, ...(directoryOwnerAddress ? [directoryOwnerAddress] : [])] : [];
      const sendIntentKey = spendIntentKey({
        kind: opts?.bearerMode ? "claim_link" : opts?.selfConsolidate ? "merge" : "send",
        assetMint: sendFeeAsset.mint,
        // Merging the two largest notes is one payment whatever the fee leaves of it.
        amountAtomic: opts?.selfConsolidate ? 0n : targetAmt,
        recipient: opts?.bearerMode ? "new claim link" : opts?.selfConsolidate ? "own vault" : bobPkHex,
        memo: rawInvInput.trim(),
      });
      await guardNewSpend(settlementDeps(), {
        nullifiersHex: (n2 ? [n1, n2] : [n1]).map((n) => recordHex(noteNullifier(n, wallet.nk))),
        intentKey: sendIntentKey,
        recipientIds: sendRecipientIds,
      });

      // Atomically reserve cluster/epoch/wallet-scoped Claim Link index BEFORE proving or broadcasting so concurrent tabs never reuse a bearer seed!
      if (opts?.bearerMode) {
        const origin = typeof window !== "undefined" ? window.location.origin : "https://audren.xyz";
        const clusterQs = cluster === "devnet" ? "?cluster=devnet&tab=links" : "?tab=links";
        const walletOwnerPkHex = bytesToHex(digestToBytes(wallet.ownerPk));
        const masterBytes = wallet.masterSeed;
        // Indices this wallet already handed out, from its own saved links: a funding memo the ledger source
        // does not show can then never make an index look unused.
        const handedOut = loadBearerLinks(walletStore())
          .filter((l) => l.cluster === cluster && l.walletOwnerPkHex === walletOwnerPkHex && typeof l.linkIndex === "number")
          .reduce((max, l) => Math.max(max, (l.linkIndex as number) + 1), 0);
        const { nextUnusedIndex } = scanSenderBearerLinks(masterBytes, freshLedger, {
          cluster,
          programId: AUDREN.programId,
          minNextIndex: handedOut,
        });
        const reserved = await reserveNextBearerLinkIndexLocked(walletStore(), {
          cluster,
          walletOwnerPkHex,
          minIndex: nextUnusedIndex,
          buildForIndex: (nextIdx) => {
            const created = createSenderBearerClaimLink(masterBytes, nextIdx, assetRef(activeAsset), {
              cluster,
              programId: AUDREN.programId,
              epoch: freshLedger.epoch,
            });
            return {
              payload: created,
              record: {
                link: `${origin}/demo/${clusterQs}#claim=${created.link}`,
                amountLabel: formatBalance(targetAmt, activeAsset.decimals),
                symbol: tokenLabel(activeAsset),
                cluster,
                createdAtMs: currentTimestampMs(),
                status: "pending",
                linkIndex: Number(nextIdx),
                walletOwnerPkHex,
              },
            };
          },
        });
        bobOwnerPk = reserved.payload.wallet.ownerPk;
        bearerLinkCreated = reserved.record.link;
        bearerWalletObj = reserved.payload.wallet;
        savedBearerRec = reserved.record;
        showBearerLinks(reserved.links);
      }

      const chgAmt = sel.change;
      const hasChg = chgAmt > 0n;
      const hasBob = true;

      // Build encrypted memos (SelfBackup + ContactChannel or X-Wing or Bearer memo, carrying optional encrypted invRef)
      let bobNote: { rho: DigestKb; cm: DigestKb };
      let bobCh55: { viewTag: Uint8Array; memo55: Uint8Array } | undefined;
      let bobXwing: Uint8Array | undefined;
      let contactChannel: ContactChannel | null = null;
      /** The salt of a first contact. With it the seed finds the encrypted channel again. */
      let contactSalt: Uint8Array | undefined;
      if (bearerWalletObj) {
        const bm = sealBearerFundingMemo(bearerWalletObj, targetAmt, activeAsset.assetId, undefined, invRefBytes);
        bobNote = bm;
        bobCh55 = { viewTag: bm.viewTag, memo55: bm.backup55 };
      } else if (!bobXwingPk) {
        const selfBob = sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, targetAmt, activeAsset.assetId, invRefBytes);
        bobNote = selfBob;
        bobCh55 = { viewTag: selfBob.viewTag, memo55: selfBob.backup55 };
      } else if (existingCh) {
        // Reuse active Contact Channel epoch (fresh random nonce + 24-bit view tag per payment — no epoch drift!)
        const pay = existingCh.sealPaymentRandom(CH_DIR_INIT_TO_RESP, targetAmt, activeAsset.assetId, invRefBytes);
        bobNote = pay;
        bobCh55 = { viewTag: pay.viewTag, memo55: pay.memo55 };
        contactChannel = existingCh;
      } else {
        const first = sendFirstContact({
          senderSeed: wallet.masterSeed,
          recipient: { ownerPk: bobOwnerPk, xwingPk: bobXwingPk },
          amount: targetAmt,
          assetId: activeAsset.assetId,
          cluster,
          programId: AUDREN.programId,
          epoch: 0,
          invRef: invRefBytes,
        });
        bobNote = first;
        bobXwing = first.mail1166;
        contactChannel = first.channel;
        contactSalt = first.salt;
      }
      const { rho: bobRho, cm: cmBob } = bobNote;

      const chgSb = hasChg ? sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, chgAmt, activeAsset.assetId, contactSalt) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb55 = chgSb ? { viewTag: chgSb.viewTag, backup55: chgSb.backup55 } : undefined;
      // What the payment leaves behind once it is on Solana. Stored with it, so it does not depend on this page.
      const followUps: FollowUp[] = [];
      if (savedBearerRec) followUps.push({ kind: "claim_link", link: savedBearerRec });
      if (contactChannel) {
        const contact = new ContactChannelBook().saveChannel(contactChannel, { address: rawRecip });
        // Without change there is no note of ours that could keep the salt, so this browser does.
        followUps.push({ kind: "contact", contact, ...(contactSalt && !hasChg ? { saltHex: bytesToHex(contactSalt) } : {}) });
      }
      const receiptCommitment = isThirdParty && !opts?.bearerMode ? bytesToHex(digestToBytes(cmBob)) : null;
      if (receiptCommitment) {
        followUps.push({
          kind: "receipt",
          record: {
            id: `sent:${receiptCommitment}`,
            walletOwnerPkHex: bytesToHex(digestToBytes(wallet.ownerPk)),
            cluster,
            // The position is filled in when the payment is found in the pool.
            receipt: createPaymentReceipt({
              cluster,
              programId: AUDREN.programId,
              epoch: freshLedger.epoch,
              globalPos: 0,
              ownerPk: bobOwnerPk,
              rho: bobRho,
              amount: targetAmt,
              asset: assetRef(activeAsset),
              invRef: invRefBytes,
            }),
            symbol: tokenLabel(activeAsset),
            decimals: activeAsset.decimals,
            recipientLabel: rawRecip,
            direction: "sent",
            createdAtMs: currentTimestampMs(),
          },
        });
      }

      let spendFlags = SPEND_FLAGS.HAS_BOB;
      if (hasChg) spendFlags |= SPEND_FLAGS.HAS_CHG;
      if (sb55) spendFlags |= SPEND_FLAGS.HAS_SB55;
      if (bobCh55) spendFlags |= SPEND_FLAGS.HAS_BOB_CH55;
      if (bobXwing) spendFlags |= SPEND_FLAGS.HAS_BOB_XWING;
      const submitter = await bindProofSubmitter(boundRelayer, suiteId === SUITE_2IN_UNION);
      spendFlags |= SPEND_FLAGS.BOUND_RELAYER;

      const validUntilSlot = await proofValidUntilSlot();
      const domainCtx = computeSpendCtx({
        programId: AUDREN.programId,
        epoch: 0,
        suiteId,
        flags: spendFlags,
        targetSeq: freshLedger.pool.nextSeq,
        pubAmount: 0n,
        relayerFee,
        feeDest,
        assetVault: relayerFee > 0n ? assetVaultPda(AUDREN.programId, 0, activeAsset.assetId).address : undefined,
        sb55,
        bobCh55,
        bobXwing,
        boundRelayer: submitter.boundRelayer,
        validUntilSlot,
      });

      const in1 = freshLedger.forest.witnessFor(
        n1.ephemSpendSk ?? wallet.spendSk,
        n1.ephemNk ?? wallet.nk,
        n1.rho,
        n1.amount,
        n1.assetId,
        n1.globalPos,
      );
      const in2 = n2
        ? freshLedger.forest.witnessFor(
            n2.ephemSpendSk ?? wallet.spendSk,
            n2.ephemNk ?? wallet.nk,
            n2.rho,
            n2.amount,
            n2.assetId,
            n2.globalPos,
          )
        : undefined;

      setOpBusy("Generating private proof locally…");
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1,
        in2,
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: chgAmt,
        hasChg,
        bobOwnerPk,
        bobRho,
        bobAmount: targetAmt,
        hasBob,
        pubTotal: relayerFee,
        pubAsset: relayerFee > 0n ? activeAsset.assetId : [0, 0],
      });

      const { paid, sent } = await submitVaultSpend({
        intentKey: sendIntentKey,
        intendedAmount: targetAmt,
        feeAsset: sendFeeAsset,
        feeMint,
        label: `${bearerLinkCreated ? "Claim link funding" : opts?.selfConsolidate ? "Note merge" : "Private payment"} of ${formatBalance(targetAmt, activeAsset.decimals)} ${sendFeeAsset.symbol}`,
        opPrefix: bearerLinkCreated ? "link" : "send",
        suiteId,
        freshLedger,
        proofBytes: proved.proofBytes,
        nf1: proved.nf1,
        nf2: n2 ? proved.nf2 : undefined,
        cmChg,
        cmBob,
        pubAmount: 0n,
        relayerFee,
        assetKind,
        assetId: activeAsset.assetId,
        mint: isSol ? undefined : activeAsset.mint,
        tokenProg: isSol ? undefined : activeAsset.tokenProgram,
        feeDest,
        sb55,
        bobCh55,
        bobXwing,
        boundRelayer: submitter.boundRelayer,
        directBurner: submitter.directBurner,
        recipientIds: sendRecipientIds,
        followUps,
        validUntilSlot,
        quoteId,
        gatewayLabel: bearerLinkCreated ? "Funding Claim Link through Gateway…" : opts?.selfConsolidate ? "Combining notes through Gateway…" : "Submitting private payment through Gateway…",
        directLabel: bearerLinkCreated ? "Funding the Claim Link from your own SOL…" : "Sending the payment with your own SOL for the network fees…",
      });

      // From here on the stored record looks after the link.
      savedBearerRec = null;
      if (sent && opts?.bearerMode) {
        setLinkAmount("");
        setLinkInvRef("");
      } else if (sent && !opts?.selfConsolidate) {
        setSendAmount("");
        setSendInvRef("");
      }
      if (!paid) return;
      const amountText = `${formatBalance(targetAmt, activeAsset.decimals)} ${tokenLabel(activeAsset)}`;
      const paymentResult = {
        title: bearerLinkCreated ? `Claim link funded (${amountText})` : opts?.selfConsolidate ? `Shielded notes combined (${amountText})` : `Private payment sent (${amountText})`,
        signatures: paid.signatures,
        namedByGateway: paid.namedByGateway,
        claimLinkUrl: bearerLinkCreated ?? undefined,
      };
      confirmedSend = paymentResult;
      showPaid(paid.id, paymentResult);
      setOpBusy("Refreshing your private balance…");
      // The refresh finds the payment in the pool and files the receipt.
      await refreshWallet({ force: true });
      const saved = receiptCommitment ? loadOutgoingReceipts(walletRecords(), cluster).find((rec) => rec.receipt.commitmentHex === receiptCommitment) : undefined;
      if (!isActiveWallet()) return;
      setOpSuccess({
        ...paymentResult,
        detail:
          `Proved locally in ${proved.proveMs.toFixed(0)} ms (${proved.proofBytes.length.toLocaleString()} B).` +
          (saved && !getVaultStorage() ? " This browser does not store receipts, so copy the payment key below before you leave." : ""),
        txViewKey: saved ? encodeTxViewKey({ ...saved.receipt, txSignature: undefined }) : undefined,
      });
    } catch (e) {
      if (confirmedSend) {
        setOpSuccess({
          ...confirmedSend,
          detail: "The payment is complete. Your balance could not be refreshed yet: refresh it before you make another payment.",
        });
        return;
      }
      if (savedBearerRec) {
        // The payment never left, or can never be finished, so the link reserved for it stays unfunded.
        const unfunded = savedBearerRec.link;
        const res = await mutateBearerLinksLocked(walletRecords(), (fresh) => fresh.filter((item) => item.link !== unfunded), { strict: false });
        showBearerLinks(res.links);
      }
      reportOperationError(e, { kind: "send", opts });
    } finally {
      await discardUnusedDirectBurner();
      setOpBusy(null);
    }
  }

  async function handleClaimBearerLink() {
    if (!wallet || !claimInspection) return;
    const unsavedSeed = unsavedSeedRefusal(seedState, "claiming funds into this Vault");
    if (unsavedSeed) return setOpError(unsavedSeed);
    setOpBusy("Syncing pool state for claim…");
    setOpError(null);
    setOpSuccess(null);
    setFeeBlock(null);
    try {
      assertSubmissionRouteReady();
      const freshLedger = await syncLedger();
      publishVaultRead(freshLedger, readVaultNotes(wallet, freshLedger));
      const freshLook = readClaimLink(claimInspection.link, freshLedger);
      const freshInsp = freshLook.inspection;
      if (freshLook.state !== "claimable") {
        setClaimLook(freshLook);
        throw new WalletDraftError(`${claimLinkText(freshLook, claimLinkInput, networkName)} Nothing was sent.`);
      }

      const note = freshInsp.unspentNotes[0];
      if (!isReviewedNote(claimInspection.unspentNotes[0], note)) {
        // A link can hold several notes. When the one on display is gone, the next one is shown before it is claimed.
        setClaimLook(freshLook);
        setClaimFeePreview(null);
        throw new WalletDraftError("This link no longer holds the funds it showed, and nothing was sent. It holds the amount now shown. Press Claim again to claim that.");
      }
      const matchedAsset = noteAssets.get(note.assetId);
      const isSol = Boolean(matchedAsset?.isNativeSol);
      const assetKind = isSol
        ? ASSET_KIND.NATIVE_SOL
        : matchedAsset?.isToken2022
          ? ASSET_KIND.TOKEN_2022
          : ASSET_KIND.SPL_TOKEN;

      let relayerFee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let boundRelayer: string | undefined;
      let feeMint: string | undefined;
      if (gatewayClient && activeGatewayUrl && matchedAsset) {
        const claimQuoteMint = quoteMintForAsset(matchedAsset);
        const claimShards = newImtShardsOf(freshLedger, [note]);
        const canReuseClaim =
          claimFeePreview !== null &&
          isSendQuoteReusable({
            preview: claimFeePreview,
            mint: claimQuoteMint,
            kemCount: 0,
            nOut: NOTES_CREATED.claim,
            gatewayUrl: activeGatewayUrl,
            nowMs: currentTimestampMs(),
          }) &&
          quotedNotes(claimFeePreview, [note], () => claimShards) !== null;
        if (canReuseClaim && claimFeePreview) {
          const gwInfo = await verifyGatewayInfo(gatewayClient);
          relayerFee = claimFeePreview.feeLam;
          feeDest = relayerFee > 0n ? claimFeePreview.feeAta : undefined;
          quoteId = claimFeePreview.quoteId;
          feeMint = claimFeePreview.feeMint;
          boundRelayer = gwInfo.feePayer;
        } else {
          const [gwInfo, q] = await Promise.all([
            verifyGatewayInfo(gatewayClient),
            gatewayClient.quote(vaultQuoteRequest({ mint: claimQuoteMint, suiteId: SUITE_1IN_UNION, nOut: NOTES_CREATED.claim, kemCount: 0, newImtShards: claimShards })),
          ]);
          const freshPreview = quotePreview(q, {
            mint: claimQuoteMint,
            kemCount: 0,
            nOut: NOTES_CREATED.claim,
            suiteId: SUITE_1IN_UNION,
            newImtShards: claimShards,
            gatewayUrl: activeGatewayUrl,
            spends: [note],
          });
          const feeCheck = verifySendFeeConfirmation({
            preview: claimFeePreview,
            fresh: freshPreview,
            format: { decimals: matchedAsset.decimals, symbol: tokenLabel(matchedAsset) },
            actionLabel: "Claim into my Vault",
            nowMs: currentTimestampMs(),
          });
          if (feeCheck.status === "reconfirm") {
            setClaimFeePreview(freshPreview);
            showDraftError(feeCheck.reason);
            return;
          }
          relayerFee = freshPreview.feeLam;
          feeDest = relayerFee > 0n ? q.feeDest : undefined;
          quoteId = q.quoteId;
          boundRelayer = gwInfo.feePayer;
          feeMint = q.feeMint;
        }
      } else if (gatewayClient && !matchedAsset) {
        throw new WalletDraftError("Add this token's mint address in Your assets first to claim gaslessly via Gateway, or switch to Direct Self-Pay.");
      }

      if (note.amount <= relayerFee) {
        throw new WalletDraftError("Claimable amount is not larger than the Gateway relay fee — switch to Direct Self-Pay to claim 100%.");
      }
      const receiveAmt = note.amount - relayerFee;
      const suiteId: ProofSuiteId = SUITE_1IN_UNION;
      // Without the mint in Your assets the claim runs self-paid (fee 0); the placeholder only labels messages.
      const claimFeeAsset: FeeAsset = matchedAsset
        ? feeAssetOf(matchedAsset)
        : { mint: "", isNativeSol: isSol, decimals: 0, symbol: "base units" };
      if (gatewayClient) {
        requireFeeAllowed({ feeAtomic: relayerFee, feeMint, asset: claimFeeAsset, amountAtomic: receiveAmt });
      }
      const claimIntentKey = spendIntentKey({
        kind: "claim",
        assetMint: claimFeeAsset.mint,
        amountAtomic: note.amount,
        recipient: walletId,
      });
      await guardNewSpend(settlementDeps(), {
        nullifiersHex: [recordHex(noteNullifier(note, freshInsp.wallet.nk))],
        intentKey: claimIntentKey,
        recipientIds: [],
      });
      const selfBob = sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, receiveAmt, note.assetId);
      const bobCh55 = { viewTag: selfBob.viewTag, memo55: selfBob.backup55 };

      let spendFlags = SPEND_FLAGS.HAS_BOB | SPEND_FLAGS.HAS_BOB_CH55;
      const submitter = await bindProofSubmitter(boundRelayer, false);
      spendFlags |= SPEND_FLAGS.BOUND_RELAYER;

      const claimValidUntil = await proofValidUntilSlot();
      const domainCtx = computeSpendCtx({
        programId: AUDREN.programId,
        epoch: 0,
        suiteId,
        flags: spendFlags,
        targetSeq: freshLedger.pool.nextSeq,
        pubAmount: 0n,
        relayerFee,
        feeDest,
        assetVault: relayerFee > 0n ? assetVaultPda(AUDREN.programId, 0, note.assetId).address : undefined,
        bobCh55,
        boundRelayer: submitter.boundRelayer,
        validUntilSlot: claimValidUntil,
      });

      setOpBusy("Generating private claim proof locally…");
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(
          note.ephemSpendSk ?? freshInsp.wallet.spendSk,
          note.ephemNk ?? freshInsp.wallet.nk,
          note.rho,
          note.amount,
          note.assetId,
          note.globalPos,
        ),
        hasChg: false,
        bobOwnerPk: wallet.ownerPk,
        bobRho: selfBob.rho,
        bobAmount: receiveAmt,
        hasBob: true,
        pubTotal: relayerFee,
        pubAsset: relayerFee > 0n ? note.assetId : [0, 0],
      });

      const { paid } = await submitVaultSpend({
        intentKey: claimIntentKey,
        intendedAmount: receiveAmt,
        feeAsset: claimFeeAsset,
        feeMint,
        label: `Claim of ${matchedAsset ? `${formatBalance(receiveAmt, matchedAsset.decimals)} ${claimFeeAsset.symbol}` : `${receiveAmt.toString()} base units`}`,
        opPrefix: "claim",
        suiteId,
        freshLedger,
        proofBytes: proved.proofBytes,
        nf1: proved.nf1,
        cmBob: selfBob.cm,
        pubAmount: 0n,
        relayerFee,
        assetKind,
        assetId: note.assetId,
        mint: isSol ? undefined : matchedAsset?.mint,
        tokenProg: isSol ? undefined : matchedAsset?.tokenProgram,
        feeDest,
        bobCh55,
        boundRelayer: submitter.boundRelayer,
        directBurner: submitter.directBurner,
        recipientIds: [],
        validUntilSlot: claimValidUntil,
        quoteId,
        gatewayLabel: "Claiming funds into your private Vault through Gateway…",
        directLabel: "Claiming funds via Direct Self-Pay…",
      });

      // Until Solana shows the claim the user keeps the link.
      if (!paid) return;
      const amtText = matchedAsset
        ? `${formatBalance(receiveAmt, matchedAsset.decimals)} ${tokenLabel(matchedAsset)}`
        : `${receiveAmt.toString()} base units`;
      const remainingAfterThis = freshInsp.unspentNotes.length - 1;

      if (remainingAfterThis === 0) {
        await mutateBearerLinksLocked(
          walletRecords(),
          (links) => links.map((item) => (item.link.includes(freshInsp.link) ? { ...item, status: "claimed" } : item)),
          { strict: false },
        ).then((res) => showBearerLinks(res.links));
        // Another link may have been opened while this one was claimed. That one stays.
        setClaimLinkInput((shown) => (holdsClaimLink(shown, freshInsp.link) ? "" : shown));
        clearClaimFragment(freshInsp.link);
      }
      showPaid(paid.id, {
        title: `Claimed ${amtText} into your private Vault`,
        signatures: paid.signatures,
        namedByGateway: paid.namedByGateway,
        detail:
          remainingAfterThis > 0
            ? `Funds are now shielded under your recovery seed. ${remainingAfterThis} more note(s) remain on that Claim Link. Claim it again to collect them.`
            : "Funds are now shielded under your recovery seed.",
      });
      setOpBusy("Refreshing balances…");
      await refreshWallet();
    } catch (e) {
      reportOperationError(e, { kind: "claim" });
    } finally {
      setClaimLookAttempt((n) => n + 1);
      await discardUnusedDirectBurner();
      setOpBusy(null);
    }
  }

  // =========================================================================
  // TAB 3: LIVE ON-CHAIN 1,024-TAP WOTS+ SPENDING CARD (0x0C / 0x0F / 0x11)
  // =========================================================================

  async function resolveActiveCardContext() {
    if (!wallet || !activeCardAsset || !connectedPubkey || !shownIdentity) throw new WalletDraftError("Connect your Solana wallet first.");
    // The page stays on this Card from here on, and a new Card gets another number: the one-time keys follow from the
    // number alone, so two Cards with one number would share them.
    setCardChoice({ assetKey: cardAssetKey, card: shownIdentity });
    setNewCardNumber(randomCardNumber());
    const { terms, cardNumber } = shownIdentity;
    const cachedMeta = verifiedCardMetaRef.current.get(shownCardKey);
    const meta = cachedMeta ?? (await deriveCardMetaOffThread({ masterSeed: wallet.masterSeed, cardNumber, terms }));
    if (!cachedMeta) verifiedCardMetaRef.current.set(shownCardKey, meta);
    return {
      name: cardName(cardNumber),
      identity: { cardNumber, terms },
      meta,
      isSol: terms.assetKind === ASSET_KIND.NATIVE_SOL,
      assetKind: terms.assetKind,
      reclaimDest: String(terms.reclaimDest),
      ownershipVerifyMs: cachedMeta ? 0 : meta.deriveMs,
      cPda: meta.cPda,
      cAta: meta.cAta,
      /** This Card in the form a review keeps it, to compare with what was on screen. */
      reviewed: {
        address: meta.cPda, configHash: bytesToHex(meta.configHash), reclaimDest: String(terms.reclaimDest), account: connectedPubkey,
      } satisfies ReviewedCard,
      /** The Card's signer. It signs for this Card's own address and reclaim account only. */
      openSigner: (nextTap: number) => PqSpendingCard.fromSeed({ masterSeed: wallet.masterSeed, cardNumber, terms, nextTap }),
    };
  }

  /**
   * Records that this browser opens a Card, which lets it pay from the Card. Done before the Card exists on Solana: a
   * Card that lands without the record could only be reclaimed here.
   */
  async function recordNewCard(address: string, card: CardIdentity): Promise<void> {
    rememberCards(walletStore(), { cluster, programId: AUDREN.programId }, [{ ...card, address }]);
    const recorded = await runExclusive(walletRestoreGenLockName(walletId), () =>
      guardedVaultWrite(`audren-card-tap:${address}`, () => {
        const storage = walletStore();
        const genRead = readWalletRestoreGeneration(storage);
        return genRead.status !== "unreadable" && markCardLocalCreated(storage, address, genRead.generation).ok;
      }),
    ).catch(() => false);
    if (!recorded) {
      throw new Error("This browser could not store the new Card, so nothing was sent. Allow site data for this page, reload it and try again.");
    }
  }

  async function handleInitSpendingCard() {
    if (!connectedPubkey || !activeCardAsset || !cardAccess.canOpen || cardLiveInfo?.status !== "uninitialized") return;
    setOpBusy("Creating Spending Card on-chain…");
    setOpError(null);
    setOpSuccess(null);
    try {
      const ctx = await resolveActiveCardContext();
      if (!isReviewedCard(cardLiveInfo, ctx.reviewed)) throw new WalletDraftError(CARD_CHANGED);
      const ixs: SolanaInstruction[] = [];
      if (!ctx.isSol) {
        ixs.push(
          buildCreateAtaIdempotentIx({
            payer: connectedPubkey,
            owner: connectedPubkey,
            mint: activeCardAsset.mint,
            tokenProgramId: activeCardAsset.tokenProgram,
          }).instruction,
        );
      }
      ixs.push(
        ixInitSpendingCard({ payer: connectedPubkey, card: ctx.meta, allowFreezable: true, tokenProg: activeCardAsset.tokenProgram }).instruction,
      );
      await recordNewCard(ctx.cPda, ctx.identity);
      const sig = await signAndSendWithExtension(ixs);
      setOpSuccess({
        title: `${ctx.name} created (${tokenLabel(activeCardAsset)})`,
        signatures: [sig],
        detail: `Up to 1,024 taps ready · Card address ${shortMintLabel(ctx.cPda)}.`,
      });
      setOpBusy("Refreshing balances…");
      await Promise.all([refreshWallet({ force: true }), refreshShownCard()]);
    } catch (e) {
      reportOperationError(e);
    } finally {
      setOpBusy(null);
    }
  }

  /** Stops an action whose net amount was shown with another issuer fee than the current one, and shows the new amount. */
  function requireShownIssuerFee(asset: DiscoveredAsset, live: IssuerFee, action: string) {
    if (issuerFeeAsShown(asset, live)) return;
    rememberIssuerFee(asset, live);
    const what = asset.transferFeeEpochUnknown || asset.detailsUnavailable ? "The issuer fee of this token is known now." : "The issuer fee changed.";
    throw new WalletDraftError(`${what} Nothing was sent. Review the new amount below before choosing ${action} again.`);
  }

  async function verifyCardCredit(asset: DiscoveredAsset, amount: bigint, action: "Load privately" | "Pay from Card") {
    if (!asset.isToken2022) return;
    const live = await readIssuerFee(rpc, asset).catch((err: Error) => { throw new WalletDraftError(err.message); });
    requireShownIssuerFee(asset, live, action);
    const estimate = cardIssuerEstimate(asset, amount);
    if (estimate?.error) throw new WalletDraftError(estimate.error);
  }

  async function handleFundCardPrivately() {
    if (!wallet || !activeCardAsset || !ledger || !cardAccess.canSpend || loadCredit?.error) return;
    setOpError(null);
    setOpSuccess(null);
    setFeeBlock(null);
    try {
      assertSubmissionRouteReady();
      const amt = parseStrictWebAmount(cardFundAmount, activeCardAsset.decimals);
      if (amt <= 0n) throw new Error("Enter an amount greater than 0.");
      setOpBusy("Privately funding Spending Card from your Shielded Vault…");
      const ctx = await resolveActiveCardContext();
      // Fund only the Card on display, and only while Solana still shows it open: a closed Card cannot pay, and this
      // wallet has no way to bring back what is sent to one.
      if (!isReviewedCard(cardLiveInfo, ctx.reviewed)) throw new WalletDraftError(CARD_CHANGED);
      if (cardLiveInfo?.status !== "active") {
        throw new Error("This Spending Card is not active on-chain. Wait for Card status to refresh or select an active Card.");
      }
      const checkCardCanReceive = async (landsBySlot: bigint) => {
        const read = cardForLoad(await rpc.getAccountInfo(ctx.cPda, "confirmed"), {
          programId: AUDREN.programId, isNativeSol: ctx.isSol, landsBySlot,
        });
        if (read.card) return read.card;
        void refreshShownCard();
        throw new WalletDraftError(read.refusal);
      };
      const liveParsedCard = await checkCardCanReceive((await proofValidUntilSlot()) + CARD_LOAD_PREPARATION_SLOTS);
      if (!describesCard(liveParsedCard, ctx.meta)) {
        throw new Error("On-chain Spending Card signing key does not match this wallet — refused to fund.");
      }
      const eligibility = evaluateCardTapEligibility({
        storage: walletStore(), cardAddress: ctx.cPda, chainNextTap: liveParsedCard.nextTap,
      });
      if (!eligibility.exclusive) {
        await refreshShownCard();
        throw new WalletDraftError("This Card can only be reclaimed here. Choose a fresh Card before loading funds.");
      }
      if (!ctx.isSol && activeCardAsset.isToken2022) await verifyCardCredit(activeCardAsset, amt, "Load privately");
      const freshLedger = await syncLedger();
      const rec = readVaultNotes(wallet, freshLedger);
      publishVaultRead(freshLedger, rec);
      const freshCardAssetBal = rec.unspent
        .filter((n) => n.assetId[0] === activeCardAsset.assetId[0] && n.assetId[1] === activeCardAsset.assetId[1])
        .reduce((sum, n) => sum + n.amount, 0n);
      if (amt > freshCardAssetBal) {
        throw new WalletDraftError(
          `Amount exceeds your shielded ${tokenLabel(activeCardAsset)} balance (${formatBalance(freshCardAssetBal, activeCardAsset.decimals)} ${tokenLabel(activeCardAsset)} available).${unfinishedScanHint(rec)}`,
        );
      }
      const dest = ctx.isSol ? ctx.cPda : ctx.cAta;
      const cardQuoteMint = quoteMintForAsset(activeCardAsset);
      let relayerFee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let boundRelayer: string | undefined;
      let feeMint: string | undefined;
      /** The notes a gateway quoted for; without a gateway they are chosen for the amount alone. */
      let quoted: NoteSelectionResult | null = null;
      if (gatewayClient && activeGatewayUrl) {
        const countNewShards = (spends: readonly RecoveredNote[]) => newImtShardsOf(freshLedger, spends);
        const shown = shownQuote({
          preview: cardFundFeePreview,
          mint: cardQuoteMint,
          kemCount: 0,
          nOut: NOTES_CREATED.publicPayout,
          gatewayUrl: activeGatewayUrl,
          nowMs: currentTimestampMs(),
          amount: amt,
          notes: rec.unspent,
          countNewShards,
        });
        if (shown) {
          const gwInfo = await verifyGatewayInfo(gatewayClient);
          relayerFee = shown.fee.feeLam;
          feeDest = relayerFee > 0n ? shown.fee.feeAta : undefined;
          quoteId = shown.fee.quoteId;
          feeMint = shown.fee.feeMint;
          boundRelayer = gwInfo.feePayer;
          quoted = selectionOf(shown.spends, amt + relayerFee);
        } else {
          const [gwInfo, resolved] = await Promise.all([
            verifyGatewayInfo(gatewayClient),
            resolveSpendFeeQuote({
              notes: rec.unspent,
              assetId: activeCardAsset.assetId,
              targetAmount: amt,
              nOut: NOTES_CREATED.publicPayout,
              countNewShards,
              fetchQuote: (suiteId, newImtShards, nOut) =>
                gatewayClient.quote(vaultQuoteRequest({ mint: cardQuoteMint, suiteId, nOut, kemCount: 0, newImtShards })),
            }),
          ]);
          const freshPreview = quotePreview(resolved.quote, {
            mint: cardQuoteMint,
            kemCount: 0,
            nOut: resolved.nOut,
            suiteId: resolved.suiteId,
            newImtShards: resolved.newImtShards,
            gatewayUrl: activeGatewayUrl,
            spends: resolved.selection.ok ? resolved.selection.selected : null,
          });
          const feeCheck = verifySendFeeConfirmation({
            preview: cardFundFeePreview,
            fresh: freshPreview,
            format: { decimals: activeCardAsset.decimals, symbol: tokenLabel(activeCardAsset) },
            actionLabel: "Load privately",
            nowMs: currentTimestampMs(),
          });
          if (feeCheck.status === "reconfirm") {
            setCardFundFeePreview(freshPreview);
            showDraftError(feeCheck.reason);
            return;
          }
          relayerFee = freshPreview.feeLam;
          feeDest = relayerFee > 0n ? freshPreview.feeAta : undefined;
          quoteId = freshPreview.quoteId;
          boundRelayer = gwInfo.feePayer;
          feeMint = freshPreview.feeMint;
          quoted = resolved.selection;
        }
      }
      const cardFeeAsset = feeAssetOf(activeCardAsset);
      if (gatewayClient) {
        requireFeeAllowed({ feeAtomic: relayerFee, feeMint, asset: cardFeeAsset, amountAtomic: amt });
      }
      const sel = quoted ?? selectSpendableNotes(rec.unspent, activeCardAsset.assetId, amt + relayerFee);
      if (!sel.ok) throw new WalletDraftError(`Insufficient shielded Vault balance to fund Card.${unfinishedScanHint(rec)}`);
      const n1 = sel.selected[0];
      const n2 = sel.selected.length === 2 ? sel.selected[1] : undefined;
      const loadIntentKey = spendIntentKey({ kind: "card_load", assetMint: cardFeeAsset.mint, amountAtomic: amt, recipient: ctx.cPda });
      await guardNewSpend(settlementDeps(), {
        nullifiersHex: (n2 ? [n1, n2] : [n1]).map((n) => recordHex(noteNullifier(n, wallet.nk))),
        intentKey: loadIntentKey,
        recipientIds: [],
      });
      const suiteId: ProofSuiteId = n2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
      const hasChg = sel.change > 0n;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, sel.change, activeCardAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb55 = chgSb ? { viewTag: chgSb.viewTag, backup55: chgSb.backup55 } : undefined;
      let cfFlags = 0;
      if (hasChg) cfFlags |= SPEND_FLAGS.HAS_CHG;
      if (sb55) cfFlags |= SPEND_FLAGS.HAS_SB55;
      const submitter = await bindProofSubmitter(boundRelayer, suiteId === SUITE_2IN_UNION);
      cfFlags |= SPEND_FLAGS.BOUND_RELAYER;
      const cfValidUntil = await proofValidUntilSlot();
      const domainCtx = computeSpendCtx({
        programId: AUDREN.programId,
        epoch: 0,
        suiteId,
        flags: cfFlags,
        targetSeq: freshLedger.pool.nextSeq,
        pubAmount: amt,
        relayerFee,
        recipient: dest,
        feeDest,
        assetVault: assetVaultPda(AUDREN.programId, 0, activeCardAsset.assetId).address,
        sb55,
        boundRelayer: submitter.boundRelayer,
        validUntilSlot: cfValidUntil,
      });
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(
          n1.ephemSpendSk ?? wallet.spendSk,
          n1.ephemNk ?? wallet.nk,
          n1.rho,
          n1.amount,
          n1.assetId,
          n1.globalPos,
        ),
        in2: n2
          ? freshLedger.forest.witnessFor(
              n2.ephemSpendSk ?? wallet.spendSk,
              n2.ephemNk ?? wallet.nk,
              n2.rho,
              n2.amount,
              n2.assetId,
              n2.globalPos,
            )
          : undefined,
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: sel.change,
        hasChg,
        hasBob: false,
        pubTotal: amt + relayerFee,
        pubAsset: activeCardAsset.assetId,
      });
      const { paid, sent } = await submitVaultSpend({
        intentKey: loadIntentKey,
        intendedAmount: amt,
        feeAsset: cardFeeAsset,
        feeMint,
        label: `Card load of ${formatBalance(amt, activeCardAsset.decimals)} ${cardFeeAsset.symbol}`,
        opPrefix: "cardfund",
        suiteId,
        freshLedger,
        proofBytes: proved.proofBytes,
        nf1: proved.nf1,
        nf2: n2 ? proved.nf2 : undefined,
        cmChg,
        pubAmount: amt,
        relayerFee,
        assetKind: ctx.assetKind,
        assetId: activeCardAsset.assetId,
        mint: ctx.isSol ? undefined : activeCardAsset.mint,
        tokenProg: ctx.isSol ? undefined : activeCardAsset.tokenProgram,
        recipient: dest,
        feeDest,
        sb55,
        boundRelayer: submitter.boundRelayer,
        directBurner: submitter.directBurner,
        recipientIds: [],
        validUntilSlot: cfValidUntil,
        beforeSubmit: async () => void (await checkCardCanReceive(cfValidUntil)),
        quoteId,
        gatewayLabel: "Relaying private Card funding through Gateway…",
        directLabel: "Funding Spending Card via Direct Self-Pay…",
      });
      if (sent) setCardFundAmount("");
      if (!paid) return void (await refreshShownCard());
      const isToken2022 = Boolean(!ctx.isSol && activeCardAsset.isToken2022);
      const arrived = paid.proven && isToken2022
        ? await readArrivedAmount(rpc, { signatures: paid.signatures, owner: ctx.cPda, mint: activeCardAsset.mint, sent: amt })
        : null;
      const loaded = cardLoadMessage({ sent: amt, isToken2022, arrived }, (atomic) => `${formatBalance(atomic, activeCardAsset.decimals)} ${tokenLabel(activeCardAsset)}`);
      showPaid(paid.id, {
        title: paid.proven ? loaded.title : `${formatBalance(sel.totalSelected, activeCardAsset.decimals)} ${tokenLabel(activeCardAsset)} left your Vault`,
        signatures: paid.signatures,
        namedByGateway: paid.namedByGateway,
        detail: paid.proven ? loaded.detail : `${SPENT_NOTE_ONLY_CAVEAT} The Card's balance shows what it holds now.`,
      });
      setOpBusy("Refreshing balances…");
      await Promise.all([refreshWallet(), refreshShownCard()]);
    } catch (e) {
      reportOperationError(e, { kind: "cardFund" });
    } finally {
      await discardUnusedDirectBurner();
      setOpBusy(null);
    }
  }

  async function handleCardPay1Tx() {
    if (!activeCardAsset || !wallet || !cardAccess.canSpend || tapCredit?.error) return;
    setOpError(null);
    setOpSuccess(null);
    setFeeBlock(null);
    try {
      assertSubmissionRouteReady();
      const recipOwner = cardPayRecipient.trim();
      if (!isValidSolanaPubkey(recipOwner)) throw new WalletDraftError("Enter a valid Solana recipient address.");
      const amt = parseStrictWebAmount(cardPayAmount, activeCardAsset.decimals);
      if (amt <= 0n) throw new WalletDraftError("Enter a payment amount greater than 0.");
      setOpBusy("Checking live Card state & signing payment…");
      const ctx = await resolveActiveCardContext();
      if (!isReviewedCard(cardLiveInfo, ctx.reviewed)) throw new WalletDraftError(CARD_CHANGED);
      if (cardLiveInfo?.status !== "active") {
        throw new Error("This Spending Card is not active on-chain. Create or select an active Card first.");
      }
      const recipientDest = ctx.isSol
        ? recipOwner
        : associatedTokenAddress(recipOwner, activeCardAsset.mint, activeCardAsset.tokenProgram).address;

      // Refresh live on-chain CardAccount + balance + recipient state and enforce exclusive local provenance
      // BEFORE funding any temporary direct-self-pay signer or signing a one-time WOTS+ leaf!
      const [liveCardAcc, liveTokens, liveCardRent, liveRecipInfo, emptyWalletMinimum] = await Promise.all([
        rpc.getAccountInfo(ctx.cPda, "confirmed"),
        ctx.isSol ? null : rpc.getAccountInfo(ctx.cAta, "confirmed"),
        ctx.isSol ? rpc.getMinimumBalanceForRentExemption(CARD_ACCOUNT_SIZE) : Promise.resolve(0n),
        rpc.getAccountInfo(recipientDest, "confirmed"),
        ctx.isSol ? rpc.getMinimumBalanceForRentExemption(0) : Promise.resolve(0n),
        verifyCardCredit(activeCardAsset, amt, "Pay from Card"),
      ]);
      const readCard = readOpenCard(liveCardAcc, AUDREN.programId);
      if (!readCard.card || !liveCardAcc) {
        await refreshShownCard();
        throw new WalletDraftError(`${readCard.refusal} Nothing was sent and no tap was used.`);
      }
      const liveParsed = readCard.card;
      if (!describesCard(liveParsed, ctx.meta)) {
        throw new Error("On-chain Spending Card signing key does not match this wallet — refused to sign.");
      }
      const preflightEligibility = evaluateCardTapEligibility({
        storage: walletStore(),
        cardAddress: ctx.cPda,
        chainNextTap: liveParsed.nextTap,
      });
      if (!preflightEligibility.exclusive) {
        await refreshShownCard();
        throw new Error(
          preflightEligibility.reason ??
            "This Card is reclaim-only in this browser. Reclaim remaining funds and open a fresh Card.",
        );
      }
      const liveCardBalance = ctx.isSol
        ? liveCardAcc.lamports > liveCardRent ? liveCardAcc.lamports - liveCardRent : 0n
        : tokenCardBalance(liveTokens, { address: ctx.cPda, mint: activeCardAsset.mint, tokenProgram: activeCardAsset.tokenProgram });
      const refusal = ctx.isSol
        ? firstSolPaymentRefusal({
            lamports: amt, recipientExists: liveRecipInfo !== null, minimum: emptyWalletMinimum,
            programAccount: liveRecipInfo?.owner === AUDREN.programId,
          })
        : null;
      if (refusal) throw new WalletDraftError(`${refusal} No tap was used.`);
      if (liveCardBalance < amt) {
        await refreshShownCard();
        throw new WalletDraftError(
          `Amount exceeds the live balance of ${ctx.name} (${formatBalance(liveCardBalance, activeCardAsset.decimals)} ${tokenLabel(activeCardAsset)} available).`,
        );
      }
      const needsRecipientAta = !ctx.isSol && !liveRecipInfo;

      let payer = connectedPubkey ?? "";
      let fee = 0n;
      let feeDest: string | undefined;
      let quoteId: string | undefined;
      let quotedFeeMint: string | undefined;
      const cardFeeAsset = feeAssetOf(activeCardAsset);
      const payLabel = `Card payment of ${formatBalance(amt, activeCardAsset.decimals)} ${cardFeeAsset.symbol}`;
      if (gatewayClient && activeGatewayUrl) {
        const cardPayMint = quoteMintForAsset(activeCardAsset);
        const [gwInfo, q] = await Promise.all([
          verifyGatewayInfo(gatewayClient),
          gatewayClient.quote({ operation: "card_pay", mint: cardPayMint, createRecipientAta: needsRecipientAta }),
        ]);
        const freshPreview: SendFeePreviewRecord = {
          mint: cardPayMint,
          kemCount: 0,
          nOut: NOTES_CREATED.cardTap,
          gatewayUrl: activeGatewayUrl,
          feeLam: gatewayAmount(q.totalFeeAtomic),
          feeMint: q.feeMint,
          expiresAtMs: q.expiresAtMs,
          quotedAtMs: currentTimestampMs(),
        };
        const feeCheck = verifySendFeeConfirmation({
          preview: cardPayFeePreview,
          fresh: freshPreview,
          format: { decimals: activeCardAsset.decimals, symbol: tokenLabel(activeCardAsset) },
          actionLabel: "Pay from Card",
          nowMs: currentTimestampMs(),
        });
        if (feeCheck.status === "reconfirm") {
          setCardPayFeePreview(freshPreview);
          showDraftError(feeCheck.reason);
          return;
        }
        payer = gwInfo.feePayer;
        fee = freshPreview.feeLam;
        feeDest = fee > 0n ? q.feeDest : undefined;
        quoteId = q.quoteId;
        quotedFeeMint = q.feeMint;
      }
      if (!payer) throw new WalletDraftError("Connect wallet or select a Gateway to pay Solana base fee.");
      // Validate LIVE available Card balance (amount + fee) BEFORE signing and advancing the WOTS+ tap!
      if (liveCardBalance < amt + fee) {
        await refreshShownCard();
        throw new WalletDraftError(
          `Insufficient Card balance (${formatBalance(liveCardBalance, activeCardAsset.decimals)} ${tokenLabel(activeCardAsset)} available; payment + fee needs ${formatBalance(amt + fee, activeCardAsset.decimals)} ${tokenLabel(activeCardAsset)}).`,
        );
      }

      // Atomically serialize WOTS+ provenance validation, leaf reservation, and signing under
      // wallet-level restore-generation lock (outermost) -> vault + per-card Web Lock (inner).
      const signTapLocked = async (signParams: { relayer: string; fee: bigint; flags: number; expirySlot: bigint }) => {
        const runSign = async () => {
          const lockedEligibility = evaluateCardTapEligibility({
            storage: walletStore(),
            cardAddress: ctx.cPda,
            chainNextTap: liveParsed.nextTap,
          });
          if (!lockedEligibility.exclusive) {
            throw new Error(
              lockedEligibility.reason ??
                "This Card is reclaim-only in this browser. Reclaim remaining funds and open a fresh Card.",
            );
          }
          const safeTap = lockedEligibility.safeNextTap;
          if (safeTap >= 1024) {
            throw new Error("All 1,024 one-time taps on this Card have been used. Reclaim remaining funds and open a fresh Card.");
          }
          return ctx.openSigner(safeTap).signTapPersisted({
            recipient: recipientDest,
            relayer: signParams.relayer,
            amount: amt,
            fee: signParams.fee,
            flags: signParams.flags,
            expirySlot: signParams.expirySlot,
            persistNextTap: (nextTap) => reserveCardTapFloor(walletStore(), ctx.cPda, nextTap),
          });
        };
        return runExclusive(walletRestoreGenLockName(walletId), () =>
          guardedVaultWrite(`audren-card-tap:${ctx.cPda}`, runSign),
        );
      };

      // The tap's expiry is set from a slot read right before signing (see `VALIDITY_SLOTS`).
      const slot = await readPlausibleSlot();
      const expirySlot = slot + VALIDITY_SLOTS.cardTap;
      // Per program/src/card.rs:260, BIND_PAYER cannot be combined with fee > 0!
      const flags = fee > 0n ? 0 : CARD_FLAGS.BIND_PAYER;

      const viaGateway = Boolean(gatewayClient);
      // The one path a tap leaves by: fee gate, guard against unresolved payments from this Card or to this
      // recipient, durable record, hand-off, then the outcome read from the Card's on-chain counter.
      const settled = await relayAndSettleTap(settlementDeps(), {
        cardPda: ctx.cPda,
        pays: { to: recipientDest, amount: amt.toString() },
        recipientIds: [recipOwner],
        label: payLabel,
        viaGateway,
        describeFailure: explainOperationError,
        assertFeeAllowed: () => {
          if (viaGateway) requireFeeAllowed({ feeAtomic: fee, feeMint: quotedFeeMint, asset: cardFeeAsset, amountAtomic: amt });
        },
        send: gatewayClient
          ? sendTapThroughGateway(gatewayClient, async () => {
              const { leafIdx, proof } = await signTapLocked({
                relayer: fee > 0n ? feeDest! : payer,
                fee,
                flags,
                expirySlot,
              });
              const payIx = ixCardPay({
                programId: AUDREN.programId,
                payer,
                cardPda: ctx.cPda,
                assetKind: ctx.assetKind,
                cardAta: ctx.isSol ? undefined : ctx.cAta,
                mint: ctx.isSol ? undefined : activeCardAsset.mint,
                tokenProg: ctx.isSol ? undefined : activeCardAsset.tokenProgram,
                recipient: recipientDest,
                feeDest,
                flags,
                leafIdx,
                amount: amt,
                fee,
                expirySlot,
                proof,
              });
              return {
                leafIdx,
                expirySlot,
                body: {
                  operationId: createOperationId("cardpay"),
                  instructionBase64: bytesToBase64(payIx.data),
                  accounts: payIx.keys,
                  computeUnitLimit: 120_000,
                  ensureAtas: needsRecipientAta
                    ? [{ owner: recipOwner, mint: activeCardAsset.mint, tokenProgram: activeCardAsset.tokenProgram }]
                    : undefined,
                  quoteId,
                },
              };
            })
          : async (handOff) => {
          if (ctx.isSol) {
            // Native SOL CardPay fits a legacy transaction and goes out through the wallet extension in one step.
            const { leafIdx, proof } = await signTapLocked({
              relayer: payer,
              fee: 0n,
              flags: CARD_FLAGS.BIND_PAYER,
              expirySlot,
            });
            const payIx = ixCardPay({
              programId: AUDREN.programId,
              payer,
              cardPda: ctx.cPda,
              assetKind: ctx.assetKind,
              recipient: recipientDest,
              flags: CARD_FLAGS.BIND_PAYER,
              leafIdx,
              amount: amt,
              fee: 0n,
              expirySlot,
              proof,
            });
            try {
              const signature = await signAndSendWithExtension([payIx], {
                onBeforeBroadcast: () => handOff.leaving({ leafIdx, expirySlot }),
                validUntilSlot: expirySlot,
              });
              return { status: "confirmed", signatures: [signature] };
            } catch (err) {
              // A wallet that broadcasts by itself is handed the transaction before its prompt. The user declining
              // that prompt is the wallet's statement that it sent nothing, which withdraws the hand-off.
              if ((err as { __audrenWalletPromptRejected?: boolean })?.__audrenWalletPromptRejected) await handOff.retract();
              throw err;
            }
          }
          // SPL / Token-2022 CardPay exceeds a legacy transaction: it goes out as Transaction v1 from a funded
          // temporary signer, and the tap is signed only after funding and the recipient-account check succeed.
          let signedTap: { leafIdx: number; expirySlot: bigint } | null = null;
          const signatures = await executeDirectSelfPay({
            proofBytes: new Uint8Array(0),
            fundLamportsOverride: needsRecipientAta ? DIRECT_TOKEN_TAP.create : DIRECT_TOKEN_TAP.existing,
            computeUnitLimit: 140_000,
            setupIxs: needsRecipientAta
              ? (burnerPayer) => [
                  buildCreateAtaIdempotentIx({
                    payer: burnerPayer,
                    owner: recipOwner,
                    mint: activeCardAsset.mint,
                    tokenProgramId: activeCardAsset.tokenProgram,
                  }).instruction,
                ]
              : undefined,
            buildSettlementIx: async (burnerPayer) => {
              const freshSlot = await readPlausibleSlot().catch(() => slot);
              const liveExp = freshSlot + VALIDITY_SLOTS.cardTap;
              const { leafIdx, proof } = await signTapLocked({
                relayer: burnerPayer,
                fee: 0n,
                flags: CARD_FLAGS.BIND_PAYER,
                expirySlot: liveExp,
              });
              signedTap = { leafIdx, expirySlot: liveExp };
              return ixCardPay({
                programId: AUDREN.programId,
                payer: burnerPayer,
                cardPda: ctx.cPda,
                assetKind: ctx.assetKind,
                cardAta: ctx.cAta,
                mint: activeCardAsset.mint,
                tokenProg: activeCardAsset.tokenProgram,
                recipient: recipientDest,
                flags: CARD_FLAGS.BIND_PAYER,
                leafIdx,
                amount: amt,
                fee: 0n,
                expirySlot: liveExp,
                proof,
              });
            },
            onSettlementBroadcast: async () => {
              if (signedTap) await handOff.leaving(signedTap);
            },
          });
          return { status: "confirmed", signatures };
        },
      });
      spendSettled.current = true;
      if (settled.outcome !== "landed") {
        if (settled.outcome === "open" && settled.accepted) setCardPayAmount("");
        await Promise.all([pointToNotices(), refreshShownCard()]);
        return;
      }
      const tapAmount = `${formatBalance(amt, activeCardAsset.decimals)} ${tokenLabel(activeCardAsset)}`;
      const payment = `Card payment #${settled.leafIdx + 1}`;
      const proven = settled.confirmedBy === "own_transaction";
      setCardPayAmount("");
      showPaid(settled.id, {
        title: proven ? `Paid ${tapAmount} to ${shortMintLabel(recipOwner)}` : `Card tap #${settled.leafIdx + 1} was used (${tapAmount})`,
        signatures: settled.signatures,
        detail: !proven
          ? TAP_COUNTER_ONLY_CAVEAT
          : tapCredit
            ? `${payment}. Estimated recipient credit after the issuer fee is ${formatBalance(tapCredit.net, activeCardAsset.decimals)} ${tokenLabel(activeCardAsset)}.`
            : `${payment}, confirmed on Solana.`,
      });
      setOpBusy("Refreshing balances…");
      await Promise.all([refreshWallet({ force: true }), refreshShownCard()]);
    } catch (e) {
      reportOperationError(e, { kind: "cardPay" });
    } finally {
      setOpBusy(null);
    }
  }

  /** Closes the Card that was on the review screen, and no other: `reviewed` is what the person agreed to there. */
  async function handleCardReclaim(reviewed: ReviewedCard, replaceWithFresh: boolean) {
    if (!connectedPubkey || !activeCardAsset || !wallet) return;
    if (replaceWithFresh && !cardAccess.canOpen) return;
    setOpBusy(
      replaceWithFresh
        ? "Reclaiming Card & preparing fresh replacement Card…"
        : "Closing Spending Card and reclaiming funds…",
    );
    setOpError(null);
    setOpSuccess(null);
    try {
      const ctx = await resolveActiveCardContext();
      if (!isReviewedCard(reviewed, ctx.reviewed)) throw new WalletDraftError(CARD_CHANGED);
      // Read the Card account again and check that it is the one this wallet derives
      // (including wotsRoot, even when discovery returns only one visible account!).
      const liveCardAcc = await rpc.getAccountInfo(ctx.cPda, "confirmed");
      if (!liveCardAcc || liveCardAcc.owner !== AUDREN.programId || liveCardAcc.data.length !== CARD_ACCOUNT_SIZE) {
        await refreshShownCard();
        throw new Error("Spending Card is not active on-chain. Refresh status first.");
      }
      const liveParsed = parseCardState(liveCardAcc.data);
      if (liveParsed.tombstone) {
        await refreshShownCard();
        throw new Error("Spending Card was already permanently closed on-chain.");
      }
      if (
        !describesCard(liveParsed, ctx.meta) ||
        liveParsed.assetKind !== ctx.assetKind ||
        liveParsed.reclaimDest !== ctx.reclaimDest ||
        (!ctx.isSol && liveParsed.cardAtaKey !== ctx.cAta)
      ) {
        throw new Error("The Card account on Solana is not the one this Vault derives. Nothing was sent. Refresh and choose the Card again.");
      }

      // The review named a return after the issuer fee. Closing does not depend on this check: when the fee cannot be
      // read, the review said that the return is an estimate or may be lower.
      const reclaimFee = activeCardAsset.isToken2022 ? await readIssuerFee(rpc, activeCardAsset).catch(() => null) : null;
      if (reclaimFee) requireShownIssuerFee(activeCardAsset, reclaimFee, "Close Card");

      const signT0 = monotonicNowMs();
      const coldSig = ctx.openSigner(liveParsed.nextTap).signReclaim();
      const directSignMs = monotonicNowMs() - signT0;

      /** What a replacement pays back to: the connected account, which need not be the one this Card was opened with. */
      const freshTerms = newCardTerms(activeCardAsset, connectedPubkey, cluster);
      const reclaimIxs: SolanaInstruction[] = [];
      if (!ctx.isSol) {
        const destInfo = await rpc.getAccountInfo(ctx.reclaimDest, "confirmed");
        if (!destInfo) {
          if (ctx.reclaimDest === freshTerms.reclaimDest) {
            reclaimIxs.push(
              buildCreateAtaIdempotentIx({
                payer: connectedPubkey,
                owner: connectedPubkey,
                mint: activeCardAsset.mint,
                tokenProgramId: activeCardAsset.tokenProgram,
              }).instruction,
            );
          } else {
            throw new Error(
              `Custom reclaim destination token account ${shortMintLabel(ctx.reclaimDest)} does not exist on-chain yet. Initialize it before reclaiming.`,
            );
          }
        }
      }
      const reclaimIx = ixCardReclaim({
        programId: AUDREN.programId,
        payer: connectedPubkey,
        cardPda: ctx.cPda,
        assetKind: ctx.assetKind,
        cardAta: ctx.isSol ? undefined : ctx.cAta,
        mint: ctx.isSol ? undefined : activeCardAsset.mint,
        tokenProg: ctx.isSol ? undefined : activeCardAsset.tokenProgram,
        reclaimDest: ctx.reclaimDest,
        coldSig,
      });
      reclaimIxs.push(reclaimIx);

      const retireClosedCard = () => {
        setDiscoveredActiveCards((prior) => prior.filter((card) => card.address !== ctx.cPda));
      };
      const rentSummary = ctx.isSol
        ? `Remaining SOL and refundable rent returned to ${shortMintLabel(ctx.reclaimDest)}.`
        : `Remaining tokens went to ${shortMintLabel(ctx.reclaimDest)} after any transfer fee. Refundable rent went to your connected wallet.`;
      const timingNote =
        ctx.ownershipVerifyMs > 0
          ? `Reclaim signed on this device in ${directSignMs.toFixed(0)} ms (first ownership check: ${ctx.ownershipVerifyMs.toFixed(0)} ms).`
          : `Reclaim signed on this device in ${directSignMs.toFixed(0)} ms.`;

      if (replaceWithFresh) {
        const fresh: CardIdentity = { cardNumber: randomCardNumber(), terms: freshTerms };
        const freshName = cardName(fresh.cardNumber);
        const newMeta = await deriveCardMetaOffThread({ masterSeed: wallet.masterSeed, ...fresh });
        const replaceIxs: SolanaInstruction[] = [];
        if (!ctx.isSol && ctx.reclaimDest !== freshTerms.reclaimDest) {
          replaceIxs.push(
            buildCreateAtaIdempotentIx({
              payer: connectedPubkey,
              owner: connectedPubkey,
              mint: activeCardAsset.mint,
              tokenProgramId: activeCardAsset.tokenProgram,
            }).instruction,
          );
        }
        replaceIxs.push(
          ixInitSpendingCard({ payer: connectedPubkey, card: newMeta, allowFreezable: true, tokenProg: activeCardAsset.tokenProgram }).instruction,
        );
        await recordNewCard(newMeta.cPda, fresh);

        const bh = (await rpc.getLatestBlockhash("confirmed")).blockhash;
        const txPlan = selectAtomicOrSplitReclaimPlan({
          feePayer: connectedPubkey,
          recentBlockhash: bh,
          reclaimIxs,
          replaceIxs,
        });

        let sigs: string[];
        if (txPlan.mode === "atomic") {
          const sig = await signAndSendWithExtension([...reclaimIxs, ...replaceIxs]);
          sigs = [sig];
          retireClosedCard();
        } else {
          const result = await replaceCardInTwoSteps(
            () => signAndSendWithExtension(reclaimIxs),
            () => {
              retireClosedCard();
              setOpBusy(`${ctx.name} reclaimed. Approve the replacement Card in your wallet (step 2 of 2).`);
              return signAndSendWithExtension(replaceIxs);
            },
          );
          if (!result.complete) {
            const notSent = Boolean((result.cause as { __audrenWalletPromptRejected?: boolean })?.__audrenWalletPromptRejected);
            showCard(notSent ? null : fresh);
            setOpSuccess({
              title: `${ctx.name} closed and funds reclaimed`,
              signatures: result.signatures,
              detail: result.cause instanceof WalletRequestCanceled
                ? `${rentSummary} You canceled the replacement. You can create a new Card when ready.`
                : notSent
                ? `${rentSummary} ${freshName} was not opened. You can create a new Card when ready. ${explainOperationError(result.cause)}`
                : `${rentSummary} Opening ${freshName} was not confirmed. Check your Cards before creating another. ${explainOperationError(result.cause)}`,
            });
            setOpBusy("Refreshing balances…");
            await Promise.allSettled([refreshWallet(), refreshShownCard()]);
            return;
          }
          sigs = result.signatures;
        }
        showCard(fresh);
        setOpSuccess({
          title:
            txPlan.mode === "atomic"
              ? `${ctx.name} reclaimed & ${freshName} opened in 1 TX`
              : `${ctx.name} reclaimed & ${freshName} opened (2 TXs)`,
          signatures: sigs,
          detail: `${rentSummary} ${freshName} is ready for 1,024 taps. ${timingNote}`,
        });
        setOpBusy("Refreshing balances…");
        await Promise.all([refreshWallet(), refreshShownCard()]);
        return;
      }

      const sig = await signAndSendWithExtension(reclaimIxs);
      retireClosedCard();
      showCard(null);
      setOpSuccess({
        title: `${ctx.name} closed & funds reclaimed`,
        signatures: [sig],
        detail: `${rentSummary} ${timingNote}`,
      });
      setOpBusy("Refreshing balances…");
      await Promise.all([refreshWallet(), refreshShownCard()]);
    } catch (e) {
      reportOperationError(e);
    } finally {
      setOpBusy(null);
    }
  }

  /** Sends SOL that reached a closed Card to the account the Card pays back to, the only place the program lets it go. */
  async function handleReturnClosedCardSol({ card, lamports }: ClosedCardSol) {
    if (!wallet || !connectedPubkey) return;
    const name = cardName(card.cardNumber);
    setOpError(null);
    setOpSuccess(null);
    setOpBusy(`Returning SOL from the closed ${name}…`);
    try {
      const meta = await deriveCardMetaOffThread({ masterSeed: wallet.masterSeed, cardNumber: card.cardNumber, terms: card.terms });
      const sig = await signAndSendWithExtension([ixCardSweepClosed({ payer: connectedPubkey, card: meta })]);
      setClosedCardSol((prior) => prior.filter((c) => c.card.address !== card.address));
      setOpSuccess({
        title: `${formatBalance(lamports, 9)} SOL returned from the closed ${name}`,
        signatures: [sig],
        detail: `It is in the Solana account ${shortMintLabel(String(card.terms.reclaimDest))}, where this Card pays back to.`,
      });
      setOpBusy("Refreshing balances…");
      await refreshWallet({ force: true });
    } catch (e) {
      reportOperationError(e);
    } finally {
      setOpBusy(null);
    }
  }

  // =========================================================================
  // TAB 5: LIVE PRIVATE DEFI (Aggregator Swap + 0x0D/0x0E Escrow CPI)
  // =========================================================================

  useEffect(() => {
    if (mode !== "wallet") return;
    let cancelled = false;
    void fetchBounded(fetch.bind(globalThis), "/api/swap/providers", { method: "GET" }, {
      label: "Swap provider list",
      timeoutMs: HTTP_DEFAULT_TIMEOUT_MS,
      maxBytes: 16 * 1024,
      redirect: "manual",
    })
      .then((r) =>
        r.ok
          ? parseBoundedJson<{ providers?: Partial<WebSwapProvidersAvailability>; bloxrouteMode?: "production" | "public-testing" } | null>(
              r,
              "Swap provider list",
            )
          : null,
      )
      .then(
        (data: { providers?: Partial<WebSwapProvidersAvailability>; bloxrouteMode?: "production" | "public-testing" } | null) => {
          if (!cancelled && data?.providers) {
            setSwapProviders({
              jupiter: data.providers.jupiter !== false,
              bloxroute: data.providers.bloxroute !== false,
              bloxrouteMode: data.bloxrouteMode === "production" ? "production" : "public-testing",
              titan: Boolean(data.providers.titan),
              dflow: Boolean(data.providers.dflow),
              okx: Boolean(data.providers.okx),
            });
          }
        },
      )
      .catch(() => {
        // Default Jupiter + bloXroute remain active
      });
    return () => {
      cancelled = true;
    };
  }, [mode]);

  /** Where the output of a swap goes. `vault` is null for a token that Audren does not hold yet. */
  async function findSwapVault(asset: DiscoveredAsset) {
    const found = await findAsset(rpc, { ...assetRef(asset), programId: AUDREN.programId, epoch: 0 });
    const refusal = swapDestinationRefusal(found.vault, tokenLabel(asset));
    if (refusal) throw new WalletDraftError(refusal);
    return found;
  }

  /** Returns true when a new quote is on display. */
  async function handleQuotePrivateSwap(ask = { venue: swapVenue, without: failedAggregators }): Promise<boolean | undefined> {
    if (!activeAsset) return;
    if (cluster === "devnet") {
      setSwapQuoteError("Swaps run on Mainnet only. Switch the network to Mainnet to get a quote.");
      return;
    }
    if (activeAsset.isNativeSol) {
      setSwapQuoteError("Private escrow swaps settle on SPL & Token-2022 mints. Switch input asset to WSOL or another token first.");
      return;
    }
    // Require explicit output asset selection (no hidden fallback!)
    const dstAsset = assetsWithShielded.find((a) => a.assetKey === swapOutAssetKey && !a.isNativeSol);
    const dstMint = dstAsset?.mint ?? "";
    if (!dstAsset || !isValidSolanaPubkey(dstMint) || dstMint === activeAsset.mint) {
      setSwapQuoteError("Choose a different SPL / Token-2022 output asset first.");
      return;
    }
    const reqSeq = ++swapQuoteSeqRef.current;
    const snapVenue = ask.venue;
    const snapInKey = activeAsset.assetKey;
    const snapOutKey = dstAsset.assetKey;
    const snapCluster = cluster;
    setQuotingSwap(true);
    const previous = draftNotice.current;
    draftNotice.current = null;
    setOpError((current) => current === previous ? null : current);
    setSwapQuoteError(null);
    setSwapQuote(null);
    try {
      const inAmount = parseStrictWebAmount(swapAmount, activeAsset.decimals);
      if (inAmount <= 0n) throw new Error("Enter a swap amount greater than 0.");
      // Refresh live Token-2022 mint & epoch whenever either swap asset is Token-2022 so scheduled epoch fee changes never misprice escrow input or re-shielding output.
      const resolveLiveT22Fee = async (asset: typeof activeAsset): Promise<{ bps: number; max: bigint }> => {
        if (!asset.isToken2022) return { bps: 0, max: 0n };
        let bps = asset.transferFeeBps ?? 0;
        let max = asset.transferFeeMax ?? 0n;
        let epochUnknown = Boolean(asset.transferFeeEpochUnknown);
        if (epochUnknown || bps > 0 || asset.hasTransferFee) {
          const [liveMintInfo, liveEpochInfo] = await Promise.all([
            rpc.getAccountInfo(asset.mint, "confirmed"),
            rpc.getEpochInfo("confirmed"),
          ]);
          if (!liveMintInfo) {
            throw new Error(`Could not read live Token-2022 mint state for ${tokenLabel(asset)} on-chain.`);
          }
          const parsedLive = parseMintAccountData(
            asset.mint,
            liveMintInfo.owner,
            liveMintInfo.data,
            BigInt(liveEpochInfo.epoch),
          );
          bps = parsedLive.transferFeeBps ?? 0;
          max = parsedLive.transferFeeMax ?? 0n;
          epochUnknown = Boolean(parsedLive.transferFeeEpochUnknown);
        }
        if (epochUnknown) {
          throw new Error(`Cannot determine active Token-2022 transfer fee epoch for ${tokenLabel(asset)} — retry when Solana RPC epoch info is available.`);
        }
        return { bps, max };
      };
      const [inT22Params, outT22Params] = await Promise.all([
        resolveLiveT22Fee(activeAsset),
        resolveLiveT22Fee(dstAsset),
        findSwapVault(dstAsset),
      ]);
      const t22InFee =
        inT22Params.bps > 0
          ? computeToken2022TransferFee(inAmount, inT22Params.bps, inT22Params.max)
          : 0n;
      const netEscrowIn = inAmount > t22InFee ? inAmount - t22InFee : 0n;
      if (netEscrowIn <= 0n) throw new Error("Swap amount is too small after Token-2022 transfer fee.");
      const slip = parseStrictSlippageBps(swapSlippageBps);
      const router = buildWebSwapRouter(swapProviders, snapVenue === "bloxroute");
      // Fresh random preview authority so quote previews never leak the connected wallet's pubkey!
      const previewAuthority = generateEd25519Signer().signer.publicKey;
      const { winner, candidates } = await router.quote({
        ...swapRouteRequest(activeAsset, dstAsset, netEscrowIn, slip),
        provider: snapVenue,
        excludeProviders: ask.without,
        userAuthority: previewAuthority,
      });
      const quotedOut = winner.outAmount;
      const quotedMinOut = winner.minOut;
      const minExpectedBySlip = (quotedOut * BigInt(10_000 - slip)) / 10_000n;
      if (quotedOut <= 0n || quotedMinOut <= 0n || quotedMinOut < minExpectedBySlip) {
        throw new Error("Aggregator quote minimum output violates requested slippage bound.");
      }
      // Subtract output Token-2022 re-shielding transfer fee (escrow_dst_ata -> dst_vault_ata)
      // because 0x0E SettleDefiEscrow checks net_credit < min_out after the final Token-2022 transfer.
      const outT22Fee =
        outT22Params.bps > 0 ? computeToken2022TransferFee(quotedOut, outT22Params.bps, outT22Params.max) : 0n;
      const minOutT22Fee =
        outT22Params.bps > 0 ? computeToken2022TransferFee(quotedMinOut, outT22Params.bps, outT22Params.max) : 0n;
      const netOutAmount = quotedOut > outT22Fee ? quotedOut - outT22Fee : 0n;
      const netMinOut = quotedMinOut > minOutT22Fee ? quotedMinOut - minOutT22Fee : 0n;
      if (netOutAmount <= 0n || netMinOut <= 0n) {
        throw new Error(`Quoted output is too small after ${tokenLabel(dstAsset)} Token-2022 re-shielding transfer fee.`);
      }
      if (reqSeq !== swapQuoteSeqRef.current) return;
      setSwapQuote({
        requestedVenue: snapVenue,
        provider: winner.provider,
        candidates,
        inAssetKey: snapInKey,
        outAssetKey: snapOutKey,
        cluster: snapCluster,
        slippageBps: slip,
        inAmount,
        inT22Fee: t22InFee,
        outAmount: netOutAmount,
        grossOutAmount: quotedOut,
        outT22Fee,
        minOut: netMinOut,
        priceImpactPct: winner.priceImpactPct,
        quotedAtMs: currentTimestampMs(),
      });
      return true;
    } catch (e) {
      if (reqSeq === swapQuoteSeqRef.current) {
        setSwapQuoteError(e instanceof Error && e.message.startsWith("All swap aggregators failed to quote")
          ? "No usable quote for this amount. Try again or choose a different aggregator."
          : explainOperationError(e));
      }
    } finally {
      if (reqSeq === swapQuoteSeqRef.current) setQuotingSwap(false);
    }
  }

  /** Asks the other aggregators after a swap through `provider` failed, and returns what the user can do next. */
  async function requoteWithout(provider: string): Promise<string> {
    const without = [...new Set([...failedAggregators, provider])];
    setFailedAggregators(without);
    setSwapVenue("auto");
    if (await handleQuotePrivateSwap({ venue: "auto", without })) {
      return `Below is a new quote without ${venueLabel(provider, swapProviders)}: check it, then choose Execute Private Swap.`;
    }
    // No other aggregator has a route, so the next quote asks this one again.
    setFailedAggregators([]);
    return "To try again, get a new quote.";
  }

  async function handleExecutePrivateSwap() {
    if (!wallet || !activeAsset || !swapQuote || !ledger || !connectedPubkey) return;
    if (cluster === "devnet") {
      setOpError("Swaps run on Mainnet only. Switch the network to Mainnet to swap.");
      return;
    }
    setOpBusy("Preparing private DeFi swap…");
    setOpError(null);
    setOpSuccess(null);
    try {
      requireNoLeftoverBurner();
      const dstAsset = assetsWithShielded.find((a) => a.assetKey === swapOutAssetKey);
      if (!dstAsset) throw new WalletDraftError("Select or add an output SPL / Token-2022 mint first.");
      if (activeAsset.isNativeSol || dstAsset.isNativeSol) {
        throw new WalletDraftError("Private DeFi Escrow swaps operate on SPL & Token-2022 mints (select WSOL SPL instead of Native SOL).");
      }
      // Revalidate exact atomic input amount, pair, cluster & slippage before execution!
      const curInAmount = parseStrictWebAmount(swapAmount, activeAsset.decimals);
      const curSlip = parseStrictSlippageBps(swapSlippageBps);
      if (
        swapQuote.requestedVenue !== swapVenue ||
        swapQuote.inAmount !== curInAmount ||
        swapQuote.inAssetKey !== activeAsset.assetKey ||
        swapQuote.outAssetKey !== dstAsset.assetKey ||
        swapQuote.cluster !== cluster ||
        swapQuote.slippageBps !== curSlip
      ) {
        setSwapQuote(null);
        throw new WalletDraftError("Swap venue, amount, pair, cluster, or slippage changed after quoting — fetch a fresh quote first.");
      }
      if (swapQuoteExpired(swapQuote.quotedAtMs, currentTimestampMs())) {
        setOpBusy("The quote is more than a minute old. Getting a new one…");
        if (await handleQuotePrivateSwap()) {
          showDraftError("Your quote was more than a minute old, so nothing was sent. Here is a new one: check it, then choose Execute Private Swap again.");
        }
        return;
      }
      // Read the Token-2022 transfer fee again right before execution: a new epoch since the quote can change it,
      // and with it the escrow input and the minimum output.
      const checkLiveT22Fee = async (asset: typeof activeAsset): Promise<{ bps: number; max: bigint }> => {
        if (!asset.isToken2022) return { bps: 0, max: 0n };
        const [liveMintInfo, liveEpochInfo] = await Promise.all([
          rpc.getAccountInfo(asset.mint, "confirmed"),
          rpc.getEpochInfo("confirmed"),
        ]);
        if (!liveMintInfo) {
          throw new WalletDraftError(`Could not verify live Token-2022 mint state for ${tokenLabel(asset)} before execution.`);
        }
        const parsedLive = parseMintAccountData(
          asset.mint,
          liveMintInfo.owner,
          liveMintInfo.data,
          BigInt(liveEpochInfo.epoch),
        );
        if (parsedLive.transferFeeEpochUnknown) {
          throw new WalletDraftError(`Cannot verify active Token-2022 transfer-fee epoch for ${tokenLabel(asset)} before execution.`);
        }
        return { bps: parsedLive.transferFeeBps ?? 0, max: parsedLive.transferFeeMax ?? 0n };
      };
      let liveOutT22 = { bps: 0, max: 0n };
      if (activeAsset.isToken2022 || dstAsset.isToken2022) {
        const [liveInT22, resolvedOutT22] = await Promise.all([
          checkLiveT22Fee(activeAsset),
          checkLiveT22Fee(dstAsset),
        ]);
        liveOutT22 = resolvedOutT22;
        const liveInFee =
          liveInT22.bps > 0 ? computeToken2022TransferFee(swapQuote.inAmount, liveInT22.bps, liveInT22.max) : 0n;
        const liveOutFee =
          liveOutT22.bps > 0 ? computeToken2022TransferFee(swapQuote.grossOutAmount, liveOutT22.bps, liveOutT22.max) : 0n;
        if (liveInFee !== swapQuote.inT22Fee || liveOutFee !== swapQuote.outT22Fee) {
          setSwapQuote(null);
          throw new WalletDraftError("Token-2022 transfer fee changed at epoch rollover — click Get live quote again before swapping.");
        }
      }

      const freshLedger = await syncLedger();
      const rec = readVaultNotes(wallet, freshLedger);
      // Use maxInputs: 1 so a single adequate note is always chosen instead of triggering unnecessary consolidation!
      const sel = selectSpendableNotes(rec.unspent, activeAsset.assetId, swapQuote.inAmount, { maxInputs: 1 });
      if (!sel.ok) {
        throw new WalletDraftError(
          sel.needsConsolidation
            ? "No single note covers this swap amount — combine two notes privately in Private Send first, or swap a smaller amount."
            : `Insufficient shielded balance for this swap.${unfinishedScanHint(rec)}`,
        );
      }

      const n1 = sel.selected[0];
      const suiteId: ProofSuiteId = SUITE_1IN_UNION;
      const nf1 = digestToBytes(hashNullifier(n1.ephemNk ?? wallet.nk, n1.rho, n1.globalPos));
      // A swap consumes a note like any other spend, so it waits while an earlier payment could still settle.
      const swapIntentKey = spendIntentKey({ kind: "swap", assetMint: activeAsset.mint, amountAtomic: swapQuote.inAmount, recipient: dstAsset.mint });
      const swapAmountLabel = `${formatBalance(swapQuote.inAmount, activeAsset.decimals)} ${tokenLabel(activeAsset)}`;
      const swapLabel = `Private swap of ${swapAmountLabel}`;
      await guardNewSpend(settlementDeps(), { nullifiersHex: [recordHex(nf1)], intentKey: swapIntentKey, recipientIds: [] });
      // Every secret of this swap: its escrow's address, the notes it leaves, and the key that cancels it.
      const ephDefi = deriveDefiEphemeralRandom(wallet.spendSk, wallet.defiViewKey);
      const { escrowSalt, cancelKey, cancelHash, defiNonce } = ephDefi;
      const escAuth = escrowAuthPda(AUDREN.programId, 0, nf1, escrowSalt).address;
      const escSrcAta = associatedTokenAddress(escAuth, activeAsset.mint, activeAsset.tokenProgram).address;
      const escDstAta = associatedTokenAddress(escAuth, dstAsset.mint, dstAsset.tokenProgram).address;

      // Build executable CPI instructions targeting the exact derived `escAuth` via the selected aggregator.
      const outerWritablePubkeys = new Set<string>([escSrcAta, escDstAta]);
      if (activeAsset.isToken2022) outerWritablePubkeys.add(activeAsset.mint);
      if (dstAsset.isToken2022) outerWritablePubkeys.add(dstAsset.mint);
      // Read the output vault and the pages the change goes to before anything is asked of an aggregator or the wallet.
      const openLeafPageId = freshLedger.pool.nextSeq >>> 8;
      const openMemoPageId = freshLedger.config.activeMemoPage;
      const [dst, [openLpInfo, openMpInfo]] = await Promise.all([
        findSwapVault(dstAsset),
        rpc.getMultipleAccounts(
          [leafPagePda(AUDREN.programId, 0, openLeafPageId).address, memoPagePda(AUDREN.programId, 0, openMemoPageId).address],
          "confirmed",
        ),
      ]);
      if (!dst.vault) {
        setOpBusy(`${tokenLabel(dstAsset)} is new to Audren. Approve its one-time registration in your wallet…`);
        await signAndSendWithExtension([
          ixRegisterAssetVault({
            programId: AUDREN.programId, payerOrAuth: connectedPubkey, epoch: 0, asset: dst.asset, tokenProg: dstAsset.tokenProgram, allowFreezable: true,
          }),
        ]);
      }

      const router = buildWebSwapRouter(swapProviders, swapQuote.provider === "bloxroute");
      // The planner tries the route out on Solana's current state. That test names neither this swap's escrow nor the wallet.
      setOpBusy("Trying out the swap route on Solana…");
      const planned = await router.planPrivateSwap({
        ...swapRouteRequest(activeAsset, dstAsset, swapQuote.inAmount, swapQuote.slippageBps),
        epoch: 0,
        nf1,
        escrowSalt,
        provider: swapQuote.provider,
        outerWritablePubkeys,
        verifySettlementTxFit: true,
        rpc,
      }).catch((e: unknown) => { throw planFailure(e); });
      const credit = routeCredit(planned, liveOutT22, swapQuote.minOut);
      if (credit === null) {
        const quoted = await handleQuotePrivateSwap();
        showDraftError(
          `The price moved below your quoted minimum while the swap was prepared. Nothing was sent. ${quoted ? "Below is a new quote: check it, then choose Execute Private Swap again." : "Get a new quote."}`,
        );
        return;
      }
      setOpBusy("Preparing private DeFi swap…");
      const routePlan = planned.plan;

      // Reject ANY route requiring unclosable extra/intermediate escrow ATAs or non-ComputeBudget setup instructions
      // BEFORE funding the disposable signer or generating a ZK proof!
      const unexpectedSetup = routePlan.setupInstructions.filter((ix) => {
        if (ix.programId === "ComputeBudget111111111111111111111111111111") return false;
        if (
          ix.programId === "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL" &&
          ix.keys.length >= 6 &&
          ix.keys[2]?.pubkey === escAuth &&
          (ix.keys[1]?.pubkey === escSrcAta || ix.keys[1]?.pubkey === escDstAta)
        ) {
          return false;
        }
        return true;
      });
      if (unexpectedSetup.length > 0 || routePlan.intermediateEscrowAtas.length > 0) {
        throw new SwapRouteFailure();
      }

      const routerProg = routePlan.routerProgramId;
      const routerIxData = routePlan.routerIxData;
      const routerAccs = routePlan.remainingAccounts;
      const routerIxHash = routePlan.routerIxHash;
      const routerAccsHash = routePlan.routerAccsHash;

      const recBundle = encodeDefiRecBundle(ephDefi);
      const hasChg = sel.change > 0n;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, sel.change, activeAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb55 = chgSb ? { viewTag: chgSb.viewTag, backup55: chgSb.backup55 } : undefined;

      // The escrow must open before this slot (see `VALIDITY_SLOTS`); proving and the wallet approval fall inside it.
      const expirySlot = (await readPlausibleSlot()) + VALIDITY_SLOTS.swapTicket;

      // The proof names the temporary signer as the only account allowed to open the escrow with it.
      const swapBurner = await openDirectBurner(false);
      let tktFlags = TKT_FLAGS.REFUND_LEFTOVER | TKT_FLAGS.BOUND_RELAYER;
      if (hasChg) tktFlags |= TKT_FLAGS.HAS_CHG;
      if (sb55) tktFlags |= TKT_FLAGS.HAS_SB55;

      const domainCtx = computeTicketOpenCtx({
        programId: AUDREN.programId,
        epoch: 0,
        suiteId,
        flags: tktFlags,
        nRouter: routerAccs.length,
        targetSeq: freshLedger.pool.nextSeq,
        swapInAmount: swapQuote.inAmount,
        relayerFee: 0n,
        minOut: swapQuote.minOut,
        expirySlot,
        srcVault: assetVaultPda(AUDREN.programId, 0, activeAsset.assetId).address,
        dstVault: assetVaultPda(AUDREN.programId, 0, dst.assetId).address,
        escrowSrcAta: escSrcAta,
        escrowDstAta: escDstAta,
        recBundle,
        routerProg,
        routerIxHash,
        routerAccsHash,
        sb55,
        boundRelayer: swapBurner.signer.publicKey,
        escrowSalt,
        cancelHash,
      });

      setOpBusy("Generating private swap proof locally…");
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(
          n1.ephemSpendSk ?? wallet.spendSk,
          n1.ephemNk ?? wallet.nk,
          n1.rho,
          n1.amount,
          n1.assetId,
          n1.globalPos,
        ),
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: sel.change,
        hasChg,
        hasBob: false,
        pubTotal: swapQuote.inAmount,
        pubAsset: activeAsset.assetId,
      });

      // Keep the draft in memory until funding and proof upload have succeeded.
      // The recovery record must be durable before the wallet signs the escrow opening.
      const tktRec: PendingDefiTicketRecord = {
        cluster,
        ticketAddress: defiTicketPda(AUDREN.programId, 0, proved.nf1).address,
        nf1Hex: bytesToHex(proved.nf1),
        defiNonceHex: bytesToHex(defiNonce),
        srcAssetId: [activeAsset.assetId[0], activeAsset.assetId[1]],
        srcMint: activeAsset.mint,
        srcTokProg: activeAsset.tokenProgram,
        escrowSrcAta: escSrcAta,
        escrowDstAta: escDstAta,
        dstAssetId: [dst.assetId[0], dst.assetId[1]],
        dstMint: dstAsset.mint,
        dstTokProg: dstAsset.tokenProgram,
        expirySlot: expirySlot.toString(),
        srcSymbol: tokenLabel(activeAsset),
        dstSymbol: tokenLabel(dstAsset),
        createdAtMs: currentTimestampMs(),
        status: "prepared",
      };

      // Run BOTH 0x0D OpenDefiEscrow AND 0x0E SettleDefiEscrow (V1 0x81, 1.4M CU, up to 4,096 B!) in one burner session!
      const extraInitNeeded = (hasChg && !openLpInfo) || (Boolean(sb55) && !openMpInfo);
      // Both escrow token accounts and the ticket, plus the ledger pages that are not open yet.
      const defiExtraAccountSizes: number[] = [165, 165, DEFI_TICKET_SIZE];
      if (hasChg && !openLpInfo) defiExtraAccountSizes.push(8_256);
      if (sb55 && !openMpInfo) defiExtraAccountSizes.push(8_256);
      const defiNfPageAddr = nfPagePda(AUDREN.programId, 0, freshLedger.pool.nfCount >>> 8).address;
      const defiAuxProbe = await rpc.getMultipleAccounts([defiNfPageAddr], "confirmed").catch(() => null);
      if (!defiAuxProbe || !defiAuxProbe[0]) defiExtraAccountSizes.push(8_256);
      // Shard rent is decided from the synced ledger, so no request names the nullifier's shard.
      if (freshLedger.imt.countNewShards([proved.nf1]) > 0) defiExtraAccountSizes.push(IMT_SHARD_SIZE);
      let sigs: string[] = [];
      // Set when a step of the swap failed after its proof had started to leave the browser.
      let swapFailure: unknown = null;
      const runSwap = (handOff: SpendHandOff) =>
        executeDirectSelfPay({
          session: swapBurner,
          onProofPublish: () => handOff.leaving(),
          onSettlementBroadcast: async (tx) => {
            showDefiTickets(await upsertPendingDefiTicketLocked(walletStore(), tktRec));
            await handOff.settling(tx);
          },
          proofBytes: proved.proofBytes,
          spend: { nullifiers: [proved.nf1], ledger: freshLedger },
          fundLamportsOverride: extraInitNeeded ? 125_000_000n : 95_000_000n,
          extraAccountDataSizes: defiExtraAccountSizes,
          extraTxCount: 3,
          setupIxs: (payer) => {
            const prep: SolanaInstruction[] = [
              buildCreateAtaIdempotentIx({ payer, owner: escAuth, mint: activeAsset.mint, tokenProgramId: activeAsset.tokenProgram }).instruction,
              buildCreateAtaIdempotentIx({ payer, owner: escAuth, mint: dstAsset.mint, tokenProgramId: dstAsset.tokenProgram }).instruction,
            ];
            if (hasChg && !openLpInfo) {
              prep.push(ixInitLeafPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: openLeafPageId }));
            }
            if (sb55 && !openMpInfo) {
              prep.push(ixInitCompactMemoPage({ programId: AUDREN.programId, payer, epoch: 0, pageId: openMemoPageId }));
            }
            return prep;
          },
          validUntilSlot: expirySlot,
          buildSettlementIx: (payer, buf, inline, live = freshLedger) =>
            ixOpenDefiEscrow({
              programId: AUDREN.programId,
              payer,
              epoch: 0,
              suiteId,
              targetSeq: freshLedger.pool.nextSeq,
              liveNextSeq: live.pool.nextSeq,
              liveNfCount: live.pool.nfCount,
              nf1: proved.nf1,
              imtWit1: live.imt.buildWitness(proved.nf1),
              cmChg,
              sb55,
              swapInAmount: swapQuote.inAmount,
              relayerFee: 0n,
              minOut: swapQuote.minOut,
              expirySlot,
              refundLeftover: true,
              nRouter: routerAccs.length,
              srcAssetId: activeAsset.assetId,
              srcMint: activeAsset.mint,
              srcTokProg: activeAsset.tokenProgram,
              escrowSrcAta: escSrcAta,
              escrowDstAta: escDstAta,
              dstAssetId: dst.assetId,
              routerProg,
              routerIxHash,
              routerAccsHash,
              recBundle,
              escrowSalt,
              cancelHash,
              memoPage: sb55 ? live.config.activeMemoPage : undefined,
              proofBuf: buf ? { address: buf, autoClose: true } : undefined,
              proofInline: inline,
              boundRelayer: payer,
            }),
          postSettleSteps: async (burnerPayer) => {
            try {
              showDefiTickets(await upsertPendingDefiTicketLocked(walletStore(), { ...tktRec, status: "open" }));
            } catch {
              // Already persisted before broadcast
            }
            const postOpen = await syncLedger();
            const pages = await settlementPages(burnerPayer, postOpen, 2);
            const settleIx = ixSettleDefiEscrow({
              programId: AUDREN.programId,
              payer: burnerPayer,
              epoch: 0,
              nf1: proved.nf1,
              escrowSalt,
              srcAssetId: activeAsset.assetId,
              srcMint: activeAsset.mint,
              srcTokProg: activeAsset.tokenProgram,
              escrowSrcAta: escSrcAta,
              escrowDstAta: escDstAta,
              dstAssetId: dst.assetId,
              dstMint: dstAsset.mint,
              dstTokProg: dstAsset.tokenProgram,
              liveNextSeq: postOpen.pool.nextSeq,
              refundLeftover: true,
              memoPage1: pages.memoPage1,
              memoPage2: pages.memoPage2,
              executeRouter: { routerProg, routerAccs, routerIxData },
            });
            return [
              ...(pages.open.length > 0
                ? [{ label: "Opening the next ledger page…", instructions: pages.open, computeUnitLimit: 120_000 }]
                : []),
              {
                label: "Settling private DeFi swap & shielding output…",
                instructions: [settleIx],
                computeUnitLimit: 1_400_000,
              },
            ];
          },
          undoSteps: async (burnerPayer) => {
            const live = await syncLedger();
            // The swap can have gone through although its confirmation got lost.
            if (swapResult(wallet, defiNonce, readVaultNotes(wallet, live).notes)) return [];
            return [
              {
                label: "The swap did not go through. Returning your funds to your Vault…",
                instructions: await cancelSwapInstructions(burnerPayer, tktRec, { escrowSalt, cancelKey }, live),
                computeUnitLimit: 400_000,
              },
            ];
          },
        });
      // Opening the escrow spends the note, so it goes through the same record, guard and settlement as every
      // other spend. The swap inside the escrow is a second step: it can fail after the note is already spent.
      const opened = await relayAndSettleSpend(settlementDeps(), {
        assertFeeAllowed: () => {},
        nullifiersHex: [recordHex(proved.nf1)],
        intentKey: swapIntentKey,
        recipientIds: [],
        outputCommitmentsHex: cmChg ? [recordHex(digestToBytes(cmChg))] : [],
        sinceNfCount: freshLedger.pool.nfCount,
        sinceNextSeq: freshLedger.pool.nextSeq,
        validUntilSlot: expirySlot,
        // The note and its change show that the funds went into the escrow, never that the swap completed.
        label: `Transfer of ${swapAmountLabel} into a swap escrow`,
        viaGateway: false,
        signerBound: true,
        followUps: [{ kind: "swap", cluster, ticketAddress: tktRec.ticketAddress, defiNonceHex: tktRec.defiNonceHex }],
        describeFailure: explainOperationError,
        send: async (handOff) => {
          try {
            sigs = await runSwap(handOff);
          } catch (err) {
            swapFailure = err;
            throw err;
          }
          return { status: "confirmed", signatures: sigs };
        },
      });
      setSwapQuote(null);
      if (opened.outcome === "earlier_landed") {
        showEarlierLanded(opened);
        await refreshWallet({ force: true });
        return;
      }
      // Whether the escrow opened is not known yet, or it can never open. The notice says which.
      if (opened.outcome === "open" || opened.outcome === "not_paid") return void (await pointToNotices());
      if (swapFailure !== null || opened.outcome !== "landed") {
        // The step that failed may have landed all the same. The note the swap left says how it ended.
        setOpBusy("Checking on Solana how the swap ended…");
        const result = await awaitSwapResult(async () => swapResult(wallet, defiNonce, readVaultNotes(wallet, await syncLedger()).notes));
        if (result === "open" || result === "unread") {
          // The swap keeps its notice, which offers to cancel it.
          const failure = swapFailure === null ? undefined : explainOperationError(swapFailure);
          const stored = loadPendingDefiTickets(walletRecords()).find((t) => t.ticketAddress === tktRec.ticketAddress) ?? null;
          await refreshPendingDefiTicketLocked(walletRecords(), stored, { ...tktRec, status: opened.outcome === "landed" ? "open" : "submitted", failure }, () => true).then(readLists, () => {});
          return void (await pointToNotices());
        }
        await endSwap(tktRec, result, activeAsset.decimals);
        if (result.outcome === "returned") {
          await refreshWallet({ force: true });
          const next = await requoteWithout(swapQuote.provider);
          // Shown in the place of the notice about it.
          if (!isActiveWallet()) return;
          void markNewsRead(settlementDeps(), [swapRecordId(tktRec.ticketAddress)]).catch(() => {});
          setOpError(
            `The swap through ${venueLabel(swapQuote.provider, swapProviders)} did not go through, which happens when the price moves or a pool runs low. The wallet cancelled it. ${returnedText(tokenLabel(activeAsset), result.amount, activeAsset.decimals)} ${next}`,
          );
          return;
        }
      }
      showDefiTickets(await removePendingDefiTicketLocked(walletRecords(), tktRec));
      setSwapAmount("");
      showPaid(swapRecordId(tktRec.ticketAddress), {
        title: `Private DeFi Swap settled (${tokenLabel(activeAsset)} → ${tokenLabel(dstAsset)})`,
        signatures: sigs,
        detail: `The output is a new private note in your Vault. Your recovery seed restores it.`,
      });
      await refreshWallet();
    } catch (e) {
      if (e instanceof SwapRouteFailure) {
        const next = await requoteWithout(swapQuote.provider);
        showDraftError(`${venueLabel(swapQuote.provider, swapProviders)} has no route for this swap that works right now. Nothing was sent and your funds have not moved. ${next}`);
      } else reportOperationError(e);
    } finally {
      await discardUnusedDirectBurner();
      setOpBusy(null);
    }
  }

  /** The ledger pages that ending a swap writes `notes` to, and the instructions that open those that do not exist yet. */
  async function settlementPages(payer: string, live: AudrenLedgerState, notes: 1 | 2) {
    const memoPage1 = live.config.activeMemoPage;
    const leafPage1 = live.pool.nextSeq >>> 8;
    const [memo1, memo2, leaf1, leaf2] = await rpc.getMultipleAccounts(
      [
        memoPagePda(AUDREN.programId, 0, memoPage1).address,
        memoPagePda(AUDREN.programId, 0, memoPage1 + 1).address,
        leafPagePda(AUDREN.programId, 0, leafPage1).address,
        leafPagePda(AUDREN.programId, 0, leafPage1 + 1).address,
      ],
      "confirmed",
    );
    const memoPage2 = (live.config.authMemoCount % COMPACT_MEMO_CAP) + notes > COMPACT_MEMO_CAP ? memoPage1 + 1 : undefined;
    const open: SolanaInstruction[] = [];
    const page = { programId: AUDREN.programId, payer, epoch: 0 };
    if (!leaf1) open.push(ixInitLeafPage({ ...page, pageId: leafPage1 }));
    if (!leaf2 && (live.pool.nextSeq & 0xff) + notes > 256) open.push(ixInitLeafPage({ ...page, pageId: leafPage1 + 1 }));
    if (!memo1) open.push(ixInitCompactMemoPage({ ...page, pageId: memoPage1 }));
    if (!memo2 && memoPage2 !== undefined) open.push(ixInitCompactMemoPage({ ...page, pageId: memoPage2 }));
    return { memoPage1, memoPage2, open };
  }

  /** Ends an open swap now and returns its funds as a private note. `payer` gets the rent of the escrow. */
  async function cancelSwapInstructions(
    payer: string,
    swap: PendingDefiTicketRecord,
    secrets: { escrowSalt: Uint8Array; cancelKey: Uint8Array },
    live: AudrenLedgerState,
  ): Promise<SolanaInstruction[]> {
    const pages = await settlementPages(payer, live, 1);
    return [
      ...pages.open,
      ixSettleDefiEscrow({
        programId: AUDREN.programId,
        payer,
        epoch: 0,
        nf1: hexToBytes(swap.nf1Hex),
        ...secrets,
        srcAssetId: swap.srcAssetId,
        srcMint: swap.srcMint,
        srcTokProg: swap.srcTokProg,
        escrowSrcAta: swap.escrowSrcAta,
        escrowDstAta: swap.escrowDstAta,
        dstAssetId: swap.dstAssetId,
        dstMint: swap.dstMint,
        dstTokProg: swap.dstTokProg,
        liveNextSeq: live.pool.nextSeq,
        refundLeftover: true,
        memoPage1: pages.memoPage1,
        memoPage2: pages.memoPage2,
      }),
    ];
  }

  async function handleCancelSwap(swap: PendingDefiTicketRecord) {
    if (!connectedPubkey || !wallet) return;
    setOpBusy("Checking the swap on Solana…");
    setOpError(null);
    setOpSuccess(null);
    try {
      // The pool-wide listing, so that no request names this swap. The ledger is read after it, so that it has what a
      // closed swap left.
      const [open] = await discoverOpenDefiEscrows([hexToBytes(swap.nf1Hex)], rpc, { programId: AUDREN.programId, epoch: 0, commitment: "confirmed" });
      const live = await syncLedger();
      if (!open) {
        const result = swapResult(wallet, hexToBytes(swap.defiNonceHex), readVaultNotes(wallet, live).notes);
        const unsettled = liveRecordIds(getRecordStore(), recordScope(cluster, walletId)).has(spendRecordId(swap.nf1Hex));
        if (!result && (unsettled || swap.status === "prepared")) {
          return showDraftError(`Solana does not show this ${swap.srcSymbol} → ${swap.dstSymbol} swap open yet, so there is nothing to cancel. The wallet keeps checking and tells you how it ended.`);
        }
        await endSwap(swap, result, assetsWithShielded.find((a) => a.mint === swap.srcMint)?.decimals);
        return void (await pointToNotices());
      }
      const cancelKey = wallet.ticketCancelKey(open.ticket);
      if (!cancelKey) throw new Error("This swap was opened with another seed, so this Vault cannot cancel it. Open the Vault that started it.");
      const ixs = await cancelSwapInstructions(connectedPubkey, swap, { escrowSalt: open.ticket.escrowSalt, cancelKey }, live);
      setOpBusy("Approve the cancellation in your wallet…");
      const sig = await signAndSendWithExtension(ixs);
      showDefiTickets(await removePendingDefiTicketLocked(walletRecords(), swap));
      showPaid(swapRecordId(swap.ticketAddress), {
        title: `Swap cancelled. Your ${swap.srcSymbol} is back in your Vault`,
        signatures: [sig],
        detail: "The funds came back as a private note.",
      });
      await refreshWallet({ force: true });
    } catch (e) {
      reportOperationError(e);
      // The swap can have ended on its own meanwhile. The refresh then says how.
      if (!(e instanceof WalletRequestCanceled)) await refreshWallet({ force: true });
    } finally {
      setOpBusy(null);
    }
  }

  // =========================================================================
  // TAB 6: PUBLIC WITHDRAWAL / FULL EXIT (0x04 SpendMasp)
  // =========================================================================

  async function handleWithdrawOrExit() {
    if (!wallet || !activeAsset || !ledger || !exitReady) return;
    setOpError(null);
    setOpSuccess(null);
    setFeeBlock(null);
    try {
      assertSubmissionRouteReady();
      const dstOwner = exitRecipient.trim();
      if (!isValidSolanaPubkey(dstOwner)) throw new WalletDraftError("Enter a valid Solana destination address (or connect wallet).");

      // Capture the user's intended pre-sync target amount BEFORE refreshing the ledger!
      const preSyncNotes = recoveredNotes.filter(
        (n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1],
      );
      const targetAmt = exitAmount === null ? null : parseStrictWebAmount(exitAmount, activeAsset.decimals);
      if (targetAmt !== null && targetAmt <= 0n) {
        throw new WalletDraftError("Enter an amount greater than 0 or choose Max available now.");
      }
      const expectedTargetAmt = targetAmt ?? largestTwoTotal(preSyncNotes);

      setOpBusy("Checking live withdrawal terms & syncing pool…");
      const freshLedger = await syncLedger();
      const rec = readVaultNotes(wallet, freshLedger);
      publishVaultRead(freshLedger, rec);
      const notesForAsset = rec.unspent.filter(
        (n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1],
      );
      if (notesForAsset.length === 0) throw new WalletDraftError(`No shielded ${tokenLabel(activeAsset)} notes available to withdraw.${unfinishedScanHint(rec)}`);
      const freshAssetTotal = notesForAsset.reduce((sum, n) => sum + n.amount, 0n);
      if (targetAmt !== null && targetAmt > freshAssetTotal) {
        throw new WalletDraftError(
          `Amount exceeds your shielded ${tokenLabel(activeAsset)} balance (${formatBalance(freshAssetTotal, activeAsset.decimals)} ${tokenLabel(activeAsset)} available).${unfinishedScanHint(rec)}`,
        );
      }

      const isSol = Boolean(activeAsset.isNativeSol);
      const liveFee = !isSol && activeAsset.isToken2022
        ? await readIssuerFee(rpc, activeAsset).catch((err: Error) => { throw new WalletDraftError(err.message); })
        : null;
      if (liveFee) rememberIssuerFee(activeAsset, liveFee);
      const feeTerms = liveFee ?? activeAsset;

      // Guard against pasting a token account (ATA) as the SPL/Token-2022 withdrawal owner — deriving ATA(tokenAccount) permanently locks funds!
      if (!isSol) {
        const dstOwnerInfo = await rpc.getAccountInfo(dstOwner, "confirmed");
        if (
          dstOwnerInfo &&
          (dstOwnerInfo.owner === SPL_TOKEN_PROGRAM_ID || dstOwnerInfo.owner === TOKEN_2022_PROGRAM_ID)
        ) {
          throw new WalletDraftError(
            "That destination address is a Solana token account, not a wallet address. Paste the Solana wallet address that owns it instead so your tokens are never locked.",
          );
        }
      }

      const recipientDest = isSol
        ? dstOwner
        : associatedTokenAddress(dstOwner, activeAsset.mint, activeAsset.tokenProgram).address;
      const needsRecipientAta = !isSol && (await rpc.getAccountInfo(recipientDest, "confirmed")) === null;

      let boundRelayer: string | undefined;
      if (gatewayClient) {
        const info = await verifyGatewayInfo(gatewayClient);
        boundRelayer = info.feePayer;
      }

      const exitMintAddr = activeAsset.isNativeSol ? "11111111111111111111111111111111" : activeAsset.mint;
      const freshCtx: WithdrawalPreviewContext = {
        mint: exitMintAddr,
        targetAmt,
        dstOwner,
        gatewayUrl: activeGatewayUrl ?? "",
        dstAtaMissing: needsRecipientAta,
        notesKey: formatWithdrawalNotesKey(notesForAsset),
        poolPauseState: freshLedger.config.paused,
        transferFeeKey: formatTransferFeeKey(feeTerms),
        decimals: activeAsset.decimals,
        tokenProgram: activeAsset.tokenProgram,
      };
      const withdrawNowMs = currentTimestampMs();
      const canReuseExit = canReuseWithdrawalPreview({
        preview: exitPreviewCtx && exitPreviewCtx.assetKey === activeAsset.assetKey ? exitPreviewCtx : null,
        fresh: freshCtx,
        isDirect: submissionMode === "direct",
        countNewShards: (spends) => newImtShardsOf(freshLedger, spends),
        nowMs: withdrawNowMs,
      });

      const freshPlan =
        canReuseExit && exitPreviewCtx
          ? exitPreviewCtx.plan
          : await resolveWithdrawalPlan({
              mint: exitMintAddr,
              assetId: activeAsset.assetId,
              targetAmt,
              notes: notesForAsset,
              poolPauseState: freshLedger.config.paused,
              isDirect: submissionMode === "direct",
              hasTransferFee: feeTerms.hasTransferFee,
              transferFeeBps: feeTerms.transferFeeBps,
              transferFeeMax: feeTerms.transferFeeMax,
              transferFeeEpochUnknown: feeTerms.transferFeeEpochUnknown,
              countNewShards: (spends) => newImtShardsOf(freshLedger, spends),
              fetchQuote: gatewayClient
                ? async (op, suiteId, newImtShards): Promise<WithdrawalQuoteInfo> => {
                    const q = await gatewayClient.quote(vaultQuoteRequest({ mint: quoteMintForAsset(activeAsset), suiteId, nOut: op === "exit" ? 0 : NOTES_CREATED.publicPayout, kemCount: 0, newImtShards, createRecipientAta: needsRecipientAta }));
                    return {
                      operation: op,
                      feeAmt: gatewayAmount(q.totalFeeAtomic),
                      feeMint: q.feeMint,
                      feeDest: q.feeDest,
                      quoteId: q.quoteId,
                      expiresAtMs: q.expiresAtMs,
                      quotedAtMs: Date.now(),
                    };
                  }
                : undefined,
            });

      const sameAssetPreview =
        exitPreviewCtx && exitPreviewCtx.assetKey === activeAsset.assetKey ? exitPreviewCtx : null;
      const exitContextChanged = Boolean(
        sameAssetPreview &&
          (sameAssetPreview.mint !== freshCtx.mint ||
            sameAssetPreview.dstOwner !== freshCtx.dstOwner ||
            sameAssetPreview.gatewayUrl !== freshCtx.gatewayUrl ||
            sameAssetPreview.targetAmt !== freshCtx.targetAmt ||
            sameAssetPreview.dstAtaMissing !== freshCtx.dstAtaMissing),
      );
      const withdrawActionLabel =
        freshPlan.route === "full_exit" &&
        freshPlan.plan.selection.ok &&
        freshPlan.plan.selection.selected.length === notesForAsset.length
          ? `Full Exit ${tokenLabel(activeAsset)}`
          : `Withdraw ${tokenLabel(activeAsset)}`;
      const verdict = verifyWithdrawalExecutionPlan({
        previewPlan: sameAssetPreview ? sameAssetPreview.plan : null,
        freshPlan,
        isDirect: submissionMode === "direct",
        expectedTargetAmt,
        format: { decimals: activeAsset.decimals, symbol: tokenLabel(activeAsset) },
        nowMs: currentTimestampMs(),
        actionLabel: withdrawActionLabel,
        contextChanged: exitContextChanged,
      });
      if (verdict.status === "blocked") throw new WalletDraftError(verdict.reason);
      if (verdict.status === "reconfirm") {
        setExitPreview(verdict.freshPlan);
        setExitPreviewCtx({ ...freshCtx, assetKey: activeAsset.assetKey, plan: verdict.freshPlan });
        showDraftError(verdict.reason);
        return;
      }

      const plan = verdict.plan;
      if (!plan.plan.selection.ok) throw new WalletDraftError(plan.summary);
      if (isSol) {
        const [dstInfo, emptyWalletMinimum] = await Promise.all([
          rpc.getAccountInfo(dstOwner, "confirmed"),
          rpc.getMinimumBalanceForRentExemption(0),
        ]);
        const refusal = firstSolPaymentRefusal({
          lamports: plan.pubOut, recipientExists: dstInfo !== null, minimum: emptyWalletMinimum,
          programAccount: dstInfo?.owner === AUDREN.programId,
        });
        if (refusal) throw new WalletDraftError(refusal);
      }
      const exitFeeAsset = feeAssetOf(activeAsset);
      if (gatewayClient) {
        requireFeeAllowed({ feeAtomic: plan.feeAmt, feeMint: plan.quote?.feeMint, asset: exitFeeAsset, amountAtomic: plan.pubOut });
      }
      const exitIntentKey = spendIntentKey({ kind: "withdraw", assetMint: exitFeeAsset.mint, amountAtomic: plan.pubOut, recipient: dstOwner });
      await guardNewSpend(settlementDeps(), {
        nullifiersHex: plan.plan.selection.selected.map((n) => recordHex(noteNullifier(n, wallet.nk))),
        intentKey: exitIntentKey,
        recipientIds: [dstOwner],
      });
      const assetKind = isSol ? ASSET_KIND.NATIVE_SOL : activeAsset.isToken2022 ? ASSET_KIND.TOKEN_2022 : ASSET_KIND.SPL_TOKEN;

      const n1 = plan.plan.selection.selected[0];
      const n2 = plan.plan.selection.selected.length === 2 ? plan.plan.selection.selected[1] : undefined;
      const suiteId: ProofSuiteId = n2 ? SUITE_2IN_UNION : SUITE_1IN_UNION;
      const hasChg = plan.privateChange > 0n;
      const chgSb = hasChg ? sealSelfBackupRandom(wallet.selfBackupKey, wallet.ownerPk, plan.privateChange, activeAsset.assetId) : undefined;
      const chgRho = chgSb?.rho;
      const cmChg = chgSb?.cm;
      const sb55 = chgSb ? { viewTag: chgSb.viewTag, backup55: chgSb.backup55 } : undefined;
      const feeDest = plan.feeAmt > 0n ? plan.quote?.feeDest : undefined;

      let exFlags = 0;
      if (hasChg) exFlags |= SPEND_FLAGS.HAS_CHG;
      if (sb55) exFlags |= SPEND_FLAGS.HAS_SB55;
      const submitter = await bindProofSubmitter(boundRelayer, suiteId === SUITE_2IN_UNION);
      exFlags |= SPEND_FLAGS.BOUND_RELAYER;
      const exValidUntil = await proofValidUntilSlot();
      const domainCtx = computeSpendCtx({
        programId: AUDREN.programId,
        epoch: 0,
        suiteId,
        flags: exFlags,
        targetSeq: freshLedger.pool.nextSeq,
        pubAmount: plan.pubOut,
        relayerFee: plan.feeAmt,
        recipient: recipientDest,
        feeDest,
        assetVault: assetVaultPda(AUDREN.programId, 0, activeAsset.assetId).address,
        sb55,
        boundRelayer: submitter.boundRelayer,
        validUntilSlot: exValidUntil,
      });

      setOpBusy("Generating withdrawal proof locally…");
      const proved = await proveSpendInWorkerOrMain({
        suiteId,
        forestRoots: freshLedger.forest.forestRoots(),
        forestBasePos: freshLedger.forest.forestBasePos(),
        domainCtx,
        in1: freshLedger.forest.witnessFor(
          n1.ephemSpendSk ?? wallet.spendSk,
          n1.ephemNk ?? wallet.nk,
          n1.rho,
          n1.amount,
          n1.assetId,
          n1.globalPos,
        ),
        in2: n2
          ? freshLedger.forest.witnessFor(
              n2.ephemSpendSk ?? wallet.spendSk,
              n2.ephemNk ?? wallet.nk,
              n2.rho,
              n2.amount,
              n2.assetId,
              n2.globalPos,
            )
          : undefined,
        chgOwnerPk: hasChg ? wallet.ownerPk : undefined,
        chgRho: hasChg ? chgRho : undefined,
        chgAmount: plan.privateChange,
        hasChg,
        hasBob: false,
        pubTotal: plan.pubOut + plan.feeAmt,
        pubAsset: activeAsset.assetId,
      });

      const { paid, sent } = await submitVaultSpend({
        intentKey: exitIntentKey,
        intendedAmount: plan.pubOut,
        feeAsset: exitFeeAsset,
        feeMint: plan.quote?.feeMint,
        label: `Withdrawal of ${formatBalance(plan.pubOut, activeAsset.decimals)} ${exitFeeAsset.symbol}`,
        opPrefix: "exit",
        suiteId,
        freshLedger,
        proofBytes: proved.proofBytes,
        nf1: proved.nf1,
        nf2: n2 ? proved.nf2 : undefined,
        cmChg,
        pubAmount: plan.pubOut,
        relayerFee: plan.feeAmt,
        assetKind,
        assetId: activeAsset.assetId,
        mint: isSol ? undefined : activeAsset.mint,
        tokenProg: isSol ? undefined : activeAsset.tokenProgram,
        recipient: recipientDest,
        feeDest,
        sb55,
        boundRelayer: submitter.boundRelayer,
        directBurner: submitter.directBurner,
        recipientIds: [dstOwner],
        validUntilSlot: exValidUntil,
        quoteId: plan.quote?.quoteId,
        ensureAtas: needsRecipientAta
          ? [{ owner: dstOwner, mint: activeAsset.mint, tokenProgram: activeAsset.tokenProgram }]
          : undefined,
        directSetupIxs: needsRecipientAta
          ? (payer) => [buildCreateAtaIdempotentIx({ payer, owner: dstOwner, mint: activeAsset.mint, tokenProgramId: activeAsset.tokenProgram }).instruction]
          : undefined,
        gatewayLabel: "Relaying withdrawal through Gateway…",
        directLabel: "Sending the withdrawal with your own SOL for the network fees…",
      });

      if (sent) setExitAmount("");
      if (!paid) return;
      const withdrew = withdrawalMessage({ sent: plan.pubOut, expected: plan.recipientNet, to: shortMintLabel(dstOwner) }, (atomic) => `${formatBalance(atomic, activeAsset.decimals)} ${tokenLabel(activeAsset)}`);
      showPaid(paid.id, {
        // Without its transaction, Solana shows of a withdrawal of whole notes only that the notes were spent.
        title: paid.proven ? withdrew.title : `${formatBalance(plan.selectedTotal, activeAsset.decimals)} ${tokenLabel(activeAsset)} left your Vault`,
        signatures: paid.signatures,
        namedByGateway: paid.namedByGateway,
        detail: paid.proven
          ? `${hasChg
            ? `${formatBalance(plan.privateChange, activeAsset.decimals)} ${tokenLabel(activeAsset)} of private change went back to your Vault.`
            : "Confirmed on Solana."}${withdrew.pending}`
          : SPENT_NOTE_ONLY_CAVEAT,
      });
      setOpBusy("Refreshing balances…");
      await refreshWallet();
    } catch (e) {
      reportOperationError(e, { kind: "exit" });
    } finally {
      await discardUnusedDirectBurner();
      setOpBusy(null);
    }
  }

  /** Verdict to show beside a previewed fee; `amountInput` is the amount field of the same form, if filled in. */
  function previewVerdict(
    preview: { feeLam: bigint; feeMint?: string } | null,
    asset: DiscoveredAsset | null | undefined,
    amountInput: string,
    knownAmount?: bigint,
  ): RejectedGatewayFee | null {
    if (!preview || !asset) return null;
    let amountAtomic = knownAmount;
    if (amountAtomic === undefined && amountInput.trim()) {
      try {
        const parsed = parseStrictWebAmount(amountInput, asset.decimals);
        if (parsed > 0n) amountAtomic = parsed;
      } catch {
        amountAtomic = undefined;
      }
    }
    return previewFeeWarning({ feeAtomic: preview.feeLam, feeMint: preview.feeMint, asset: feeAssetOf(asset), amountAtomic });
  }

  function runRelayAction(action: RelayAction): Promise<void> {
    if (action.kind === "send") return handlePrivateSend(action.opts);
    if (action.kind === "claim") return handleClaimBearerLink();
    if (action.kind === "cardFund") return handleFundCardPrivately();
    if (action.kind === "cardPay") return handleCardPay1Tx();
    return handleWithdrawOrExit();
  }

  /**
   * Repeats the blocked action once with the user's approval of exactly the blocked ask (this gateway,
   * network, asset, amount and fee). The approval is gone when that action ends, whatever its result.
   */
  function approveBlockedFeeAndRetry() {
    if (!feeBlock || feeRetryIssue) return;
    const { error, action } = feeBlock;
    const approval = error.approval();
    if (!approval) return;
    setFeeBlock(null);
    void feeApprovals.current.runApproved(approval, () => runRelayAction(action));
  }

  /**
   * Storage a restored seed is written to. Restoring a seed is the user's explicit decision to replace
   * what this browser holds, so a vault that can no longer be unlocked is replaced by an empty one first.
   * That erases every record of the unopenable vault, which the confirmation says before the user agrees.
   */
  async function storageForRestoredSeed(): Promise<Storage | null> {
    if (vaultStorageStatus === "locked" || vaultStorageStatus === "passphrase_required") {
      const vault = await resetVaultStorage();
      setVaultStorageStatus(vault.status);
      setVaultPassphraseOn(false);
    }
    return getVaultStorage();
  }

  function switchMode(next: AppMode, permView?: PermissionsSubView) {
    setAuditorAutoVerifyNonce(0);
    setConnectError(null);
    setOpError(null);
    setOpSuccess(null);
    const params = new URLSearchParams(searchParams.toString());
    params.delete("preview");
    if (next !== "sandbox") params.delete("sampleFee");
    if (mode === "sandbox") params.delete("sample");
    if (next === "wallet") {
      params.delete("mode");
      params.delete("sample");
      params.delete("view");
    } else {
      params.set("mode", next);
      params.delete("tab");
      if (next !== "permissions") {
        params.delete("sample");
        params.delete("view");
      } else if (permView) {
        params.set("view", permView);
      }
    }
    const qs = params.toString();
    router.push(qs ? `/demo/?${qs}` : "/demo/", { scroll: false });
  }

  // Empty while the seed is not backed up: no part of the page can hand out an address before that.
  const fullAddr = wallet && !keysRefusal ? wallet.fullAddress() : "";
  const compactAddr = fullAddr && wallet && connectedPubkey ? wallet.compactAddress(pubkeyBytes(connectedPubkey)) : fullAddr;
  const swapOutAsset = useMemo(
    () => assetsWithShielded.find((a) => a.assetKey === swapOutAssetKey) ?? null,
    [assetsWithShielded, swapOutAssetKey],
  );
  const wsolAsset = useMemo(
    () => assetsWithShielded.find((a) => !a.isNativeSol && a.mint === WSOL_MINT) ?? null,
    [assetsWithShielded],
  );
  const ownedDropdownAssets = useMemo(
    () =>
      assetsWithShielded.filter(
        (a) => a.shieldedBalance > 0n || isDisplayableBalance(a.publicBalance, a.decimals),
      ),
    [assetsWithShielded],
  );
  const otherDropdownAssets = useMemo(
    () =>
      assetsWithShielded.filter(
        (a) => a.shieldedBalance === 0n && !isDisplayableBalance(a.publicBalance, a.decimals),
      ),
    [assetsWithShielded],
  );
  const activeAssetNotes = useMemo(() => {
    if (!activeAsset) return [];
    return recoveredNotes.filter(
      (n) => n.assetId[0] === activeAsset.assetId[0] && n.assetId[1] === activeAsset.assetId[1],
    );
  }, [activeAsset, recoveredNotes]);
  const maxSwapSingleNoteAtomic = useMemo(() => {
    if (!activeAsset) return 0n;
    const largest = activeAssetNotes.reduce((m, n) => (n.amount > m ? n.amount : m), 0n);
    return largest > 0n ? largest : activeAsset.shieldedBalance;
  }, [activeAsset, activeAssetNotes]);
  const canChooseFundedAsset = assetsWithShielded.some((asset) =>
    asset.shieldedBalance > 0n && (walletTab !== "defi" || !asset.isNativeSol),
  );
  const retryEmptyToken = activeAsset?.detailsUnavailable && !canChooseFundedAsset;
  const emptyVaultNotice = wallet && ledger && !syncError && activeAsset && activeAsset.shieldedBalance === 0n && (
    <div className="empty-vault-notice">
      <span>
        You have no shielded <strong>{tokenLabel(activeAsset)}</strong>.{" "}
        {canChooseFundedAsset
          ? "Choose an asset with a private balance."
          : retryEmptyToken
            ? "Refresh token details before adding funds."
            : activeAsset.unsupportedReason
              ? "Choose a supported asset to add funds."
              : "Shield funds from your public wallet first."}
        {walletTab === "links" && " You can still redeem a link below."}
      </span>
      <button
        type="button"
        className="btn-secondary"
        disabled={retryEmptyToken && (syncing || Boolean(opBusy))}
        onClick={() => {
          if (retryEmptyToken) {
            void syncAll({ force: true });
          } else if (canChooseFundedAsset || activeAsset.unsupportedReason) {
            setAssetFilterQuery("");
            const assets = document.getElementById("wallet-assets");
            assets?.scrollIntoView({ block: "start" });
            assets?.focus({ preventScroll: true });
          } else {
            selectWalletTab("deposit");
          }
        }}
      >
        {retryEmptyToken ? syncing ? "Retrying…" : "Retry token sync"
          : canChooseFundedAsset || activeAsset.unsupportedReason ? "Choose asset" : `Shield ${tokenLabel(activeAsset)}`}
      </button>
    </div>
  );
  const shieldCredit = cardIssuerEstimate(activeAsset, depositInput.amount);
  const shieldFeeUnknown = Boolean(activeAsset?.isToken2022 && (activeAsset.detailsUnavailable || activeAsset.transferFeeEpochUnknown));
  const swapInput = checkAmount(swapAmount, activeAsset?.decimals ?? 0);
  const quoteMatchesSwap = swapQuote && swapOutAsset && swapQuote.cluster === cluster &&
    swapQuote.inAssetKey === activeAsset?.assetKey && swapQuote.outAssetKey === swapOutAsset.assetKey &&
    swapQuote.inAmount === swapInput.amount && swapQuote.requestedVenue === swapVenue &&
    swapQuote.slippageBps === Number(swapSlippageBps);
  let slippageError: string | null = null;
  try {
    parseStrictSlippageBps(swapSlippageBps);
  } catch (error) {
    slippageError = (error as Error).message;
  }
  const activeSendFeePreview =
    activeAsset &&
    sendFeePreview &&
    sendFeePreview.mint === quoteMintForAsset(activeAsset) &&
    sendFeePreview.gatewayUrl === activeGatewayUrl
      ? sendFeePreview
      : null;
  const activeCardFundFeePreview =
    cardAccess.canSpend && activeCardAsset &&
    cardFundFeePreview &&
    cardFundFeePreview.mint === quoteMintForAsset(activeCardAsset) &&
    cardFundFeePreview.gatewayUrl === activeGatewayUrl
      ? cardFundFeePreview
      : null;
  const activeCardPayFeePreview =
    cardAccess.canSpend && activeCardAsset &&
    cardPayFeePreview &&
    cardPayFeePreview.mint === quoteMintForAsset(activeCardAsset) &&
    cardPayFeePreview.gatewayUrl === activeGatewayUrl
      ? cardPayFeePreview
      : null;
  const activeExitPreview =
    routeReady && activeAsset && !activeAsset.transferFeeEpochUnknown && exitReady && exitPreview && exitPreviewCtx?.assetKey === activeAsset.assetKey &&
    exitPreviewCtx.transferFeeKey === formatTransferFeeKey(activeAsset) &&
    exitPreviewCtx.dstOwner === exitRecipient.trim() && exitPreviewCtx.gatewayUrl === (activeGatewayUrl ?? "") &&
    exitPreviewCtx.targetAmt === (exitAmount === null ? null : exitInput.amount) &&
    exitPreviewCtx.notesKey === formatWithdrawalNotesKey(activeAssetNotes) && exitPreviewCtx.poolPauseState === ledger?.config.paused
      ? exitPreview : null;
  const exitAmounts = withdrawalAmounts(activeExitPreview, activeAsset?.shieldedBalance ?? 0n);
  const merge = useMergeQuote({
    enabled: mode === "wallet" && ((walletTab === "send" && manageBalance) ||
      (walletTab === "exit" && activeExitPreview?.route === "consolidate_first")),
    mint: activeAsset ? quoteMintForAsset(activeAsset) : "", assetId: activeAsset?.assetId,
    notes: activeAssetNotes, ledger, client: gatewayClient, gatewayUrl: activeGatewayUrl,
  });
  const solAsset = discoveredAssets.find((asset) => asset.isNativeSol);
  const publicSol = connectedPubkey && solAsset && !solAsset.balanceUnavailable ? solAsset.publicBalance : null;
  const directDraft = walletTab === "send" ? sendInput.amount : walletTab === "links" ? linkInput.amount : walletTab === "card" ? fundInput.amount : 0n;
  const draftAsset = walletTab === "card" ? activeCardAsset : activeAsset;
  const directInputs = useMemo(() => {
    if (submissionMode !== "direct" || mode !== "wallet" || !draftAsset || !directDraft) return undefined;
    const selected = selectSpendableNotes(recoveredNotes, draftAsset.assetId, directDraft);
    return selected.ok ? selected.selected.length : undefined;
  }, [submissionMode, mode, draftAsset, directDraft, recoveredNotes]);
  function feeIssue({ error, retry }: { error: string | null; retry: () => void }, retryLabel?: string) {
    return error && (
      <FeeQuoteIssue
        error={error}
        retry={retry}
        retryLabel={retryLabel}
        disabled={Boolean(opBusy)}
        onDirect={submissionMode === "direct" ? undefined : () => setSubmissionMode("direct")}
      />
    );
  }
  const maxProblem = spendMax?.error && (
    <div className="fee-quote-issue" role="alert">
      {spendMax.error}
      {submissionMode !== "direct" && (
        <div>
          <button type="button" className="wallet-text-action" onClick={() => setSubmissionMode("direct")}>
            Use Direct Self-Pay
          </button>
        </div>
      )}
    </div>
  );
  function quoteStatus(quote: ReturnType<typeof usePaymentQuote>) {
    if (quote.error) return feeIssue(quote);
    if (quote.requested) return <span className="direct-cost" role="status">Checking the gateway fee…</span>;
    return null;
  }
  const needsDirectPayer = submissionMode === "direct" && !connectedPubkey;
  const mergeFee = merge.preview?.feeLam ?? 0n;
  const combining = activeAsset && (
    <div className="merge-notes">
      {activeAssetNotes.length < 2 ? (
        <span>You need at least two notes of the same asset to combine them.</span>
      ) : (
        <>
          <span>Combine the two largest notes into one. Funds stay in your Vault. This does not send a payment or withdraw funds.</span>
          {submissionMode === "direct" ? (
            <DirectAdvance notes={2} publicSol={publicSol} />
          ) : !gatewayClient ? (
            <span>Select a gateway or Direct Self-Pay to continue.</span>
          ) : merge.preview ? (
            <>
              <span>Gateway fee {formatBalance(mergeFee, activeAsset.decimals)} {tokenLabel(activeAsset)}.{" "}
                {merge.total > mergeFee
                  ? `Combined note ${formatBalance(merge.total - mergeFee, activeAsset.decimals)} ${tokenLabel(activeAsset)}.`
                  : "These notes do not cover the fee. Try a different route."}
              </span>
              <GatewayFeeWarning verdict={previewVerdict(merge.preview, activeAsset, "", merge.total - mergeFee)} asset={feeAssetOf(activeAsset)} />
            </>
          ) : merge.error ? (
            feeIssue(merge)
          ) : <span role="status">Checking the fee to combine notes…</span>}
          <div>
            <button
              type="button"
              className="btn-secondary"
              style={{ padding: "8px 13px", fontSize: 12.5 }}
              disabled={needsDirectPayer || Boolean(opBusy) || !ledger || Boolean(syncError) || merge.total <= mergeFee ||
                (submissionMode !== "direct" && !merge.preview)}
              onClick={() => void handlePrivateSend({ selfConsolidate: true, amountOverride: "" })}
            >
              Combine top 2 {tokenLabel(activeAsset)} notes privately
            </button>
            <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
          </div>
        </>
      )}
    </div>
  );
  const coversAllExitNotes = Boolean(
    activeExitPreview &&
      activeExitPreview.route === "full_exit" &&
      activeExitPreview.plan.selection.ok &&
      activeAssetNotes.length > 0 &&
      activeExitPreview.plan.selection.selected.length === activeAssetNotes.length,
  );
  const activeLinkCreateFeePreview =
    activeAsset &&
    linkCreateFeePreview &&
    linkCreateFeePreview.mint === quoteMintForAsset(activeAsset) &&
    linkCreateFeePreview.gatewayUrl === activeGatewayUrl
      ? linkCreateFeePreview
      : null;
  function debit(amount: bigint, preview: SendFeePreviewRecord | null, asset: typeof activeAsset, cardBalance?: bigint) {
    if (!asset) return { total: null, error: null };
    return quotedDebit(amount, preview, cardBalance ?? (vaultBalanceReady ? asset.shieldedBalance : null), asset.decimals, tokenLabel(asset),
      cardBalance === undefined ? "Vault" : "Card");
  }
  const sendDebit = debit(sendInput.amount, activeSendFeePreview, activeAsset);
  const linkDebit = debit(linkInput.amount, activeLinkCreateFeePreview, activeAsset);
  const fundDebit = debit(fundInput.amount, activeCardFundFeePreview, activeCardAsset);
  const payDebit = debit(payInput.amount, activeCardPayFeePreview, activeCardAsset, cardLiveInfo?.balance ?? 0n);
  const loadError = fundInput.error ?? loadCredit?.error ?? fundDebit.error;
  const tapError = payInput.error ?? tapCredit?.error ?? payDebit.error;
  const cardRetry = feeBlock?.action.kind === "cardFund" || feeBlock?.action.kind === "cardPay";
  const feeRetryIssue = !cardRetry ? null
    : cardAccess.needsRefresh ? "Refresh token details before approving a fee for this Card."
    : !cardAccess.canSpend ? "Check the Card status before approving this fee."
    : feeBlock.action.kind === "cardPay" ? tapError
    : !vaultBalanceReady ? "Refresh the Vault balance before approving this fee." : loadError;
  // A payment that another notice is about, a swap or a record that can no longer be judged, is not listed twice.
  const toldElsewhere = new Set([...unjudgeable, ...pendingDefiTickets.map((t) => ({ nfHex: t.nf1Hex }))].map((r) => spendRecordId(r.nfHex)));
  const openNotices = notices.open.filter((n) => !toldElsewhere.has(n.id));
  // Reading the notice counts for everything up to the last note of the pool, so it waits until all of that was searched.
  const received = vaultScan?.complete ? receivedSince(allVaultNotes, receivedRead) : [];
  const receivedAmount = (assetId: RecoveredNote["assetId"], amount: bigint) => {
    const asset = noteAssets.get(assetId);
    return asset ? `${formatBalance(amount, asset.decimals)} ${tokenLabel(asset)}` : null;
  };
  const news = received.length > 0 ? [{ id: RECEIVED_NOTICE_ID, text: receivedText(received, receivedAmount) }, ...notices.news] : notices.news;
  const claimNote = claimInspection?.unspentNotes[0] ?? null;
  const activeClaimFeePreview = claimFeePreviewStatus === "ready" && claimNote && claimFeePreview &&
    claimFeePreview.gatewayUrl === activeGatewayUrl && claimFeePreview.notesKey === formatWithdrawalNotesKey([claimNote])
    ? claimFeePreview : null;
  const claimConsumed = Boolean(activeClaimFeePreview && claimNote && activeClaimFeePreview.feeLam >= claimNote.amount);
  const canSubmit = (preview: SendFeePreviewRecord | null) =>
    submissionMode === "direct" ? !needsDirectPayer : routeReady && Boolean(preview);
  const clusterPendingDefiTickets = useMemo(
    () => pendingDefiTickets.filter((t) => t.cluster === cluster),
    [pendingDefiTickets, cluster],
  );
  const clusterSavedBearerLinks = useMemo(
    () => savedBearerLinks.filter((item) => item.cluster === cluster && !item.archived),
    [savedBearerLinks, cluster],
  );
  const clusterArchivedBearerLinks = useMemo(
    () => savedBearerLinks.filter((item) => item.cluster === cluster && Boolean(item.archived)),
    [savedBearerLinks, cluster],
  );

  const showLiveWallet = modeResolved && mode !== "sandbox" && !balancePreview;

  return (
    <div className="page-shell demo-page">
      <SiteHeader
        current={mode === "permissions" ? "permissions" : "demo"}
        sandboxHref={sandboxHref}
        cluster={cluster}
        walletTarget={modeResolved && mode === "wallet"
          ? wallet ? "actions" : vaultStorageStatus === "passphrase_required" ? "vault-unlock"
            : vaultStorageStatus === "locked" ? "seed-backup-toggle" : undefined
          : undefined}
      />
      <main id="main" tabIndex={-1} data-mode={mode}>
        <div className="container">
          {/* Top Header & Swiss Mode Switcher */}
          <div className="demo-header">
            <div>
              <h1 id="workspace-title" tabIndex={-1}>
                {!modeResolved
                  ? "Audren App"
                  : mode === "permissions"
                    ? balancePreview ? "Sample balance proof" : "View keys & permissions"
                    : mode === "sandbox"
                      ? "Browser sandbox"
                      : "Audren Shielded Vault"}
              </h1>
              <p>
                {!modeResolved
                  ? "Loading local workspace…"
                  : mode === "permissions"
                    ? balancePreview
                      ? "Prove you meet a minimum without showing your balance. Try it with sample funds and no wallet."
                      : "Share a receipt, check a payment or prove a minimum balance without sharing your spending key."
                    : mode === "sandbox"
                      ? "Try a payment and verify its proof in your browser. No wallet or real funds needed."
                      : (
                        <>
                          Start with <button
                            type="button"
                            className="backup-jump"
                            onClick={() => {
                              setShowSeedTools(true);
                              document.getElementById("seed-backup-toggle")?.focus();
                            }}
                          >Seed &amp; backup</button> to save your recovery seed. Use Shield to add funds, then Private Send
                          to pay an Audren address. This app has not yet had an independent audit.
                        </>
                      )}
              </p>
            </div>

            <div className="demo-mode-tabs" role="tablist" aria-label="App workspace mode">
              {(
                [
                  ["wallet", "Wallet", Wallet],
                  ["permissions", "Permissions", ShieldCheck],
                  ["sandbox", "Sandbox", Cpu],
                ] as const
              ).map(([id, label, Icon]) => (
                <button
                  key={id}
                  id={`mode-tab-${id}`}
                  disabled={Boolean(opBusy)}
                  type="button"
                  role="tab"
                  aria-selected={mode === id}
                  aria-controls={modeResolved && mode === id ? `mode-panel-${id}` : undefined}
                  tabIndex={mode === id ? 0 : -1}
                  onClick={() => switchMode(id)}
                  onKeyDown={selectTabWithKey}
                  className={`demo-mode-tab ${mode === id ? "is-active" : ""}`}
                >
                  <Icon size={15} aria-hidden="true" /> {label}
                </button>
              ))}
            </div>
          </div>

          {/* Shared Cluster, Sync & Wallet Bar for Wallet + Permissions */}
          {showLiveWallet && (
            <div
              style={{
                display: "flex",
                flexWrap: "wrap",
                gap: 10,
                alignItems: "center",
                justifyContent: "space-between",
                padding: "11px 16px",
                borderRadius: 6,
                border: "1px solid var(--rule)",
                background: "var(--sheet)",
                marginBottom: 20,
              }}
            >
              <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center", minWidth: 0, maxWidth: "100%" }}>
                {(["mainnet-beta", "devnet"] as const).map((c) => (
                  <button
                    key={c}
                    type="button"
                    data-network={c}
                    className={cluster === c ? "btn-primary" : "btn-secondary"}
                    style={{ padding: "6px 12px", fontSize: 12.5 }}
                    disabled={Boolean(opBusy)}
                    aria-pressed={cluster === c}
                    onClick={() => setCluster(c)}
                  >
                    {c === "mainnet-beta" ? "Mainnet" : "Devnet"}
                  </button>
                ))}

                {mode === "wallet" && (
                  <>
                    <select
                      name="submissionRoute"
                      disabled={Boolean(opBusy)}
                      aria-label="Transaction submission route"
                      value={submissionMode}
                      onChange={(e) => setSubmissionMode(e.target.value as SubmissionMode)}
                      style={{ ...INPUT_STYLE, width: "auto", maxWidth: "100%", minWidth: 0, minHeight: 44, padding: "6px 10px", fontSize: 14 }}
                    >
                      <option value="gateway">Audren Gateway · token fee</option>
                      <option value="custom">Custom gateway URL</option>
                      <option value="direct">Direct self-pay · SOL</option>
                    </select>

                    {submissionMode === "custom" && (
                      <span style={{ display: "inline-flex", flexDirection: "column", gap: 3, minWidth: 0, maxWidth: "100%" }}>
                        <input
                          name="customGatewayUrl"
                          disabled={Boolean(opBusy)}
                          aria-label="Custom gateway address"
                          aria-invalid={customGatewayDraft.trim() !== "" && !customGatewayDraftCheck.ok}
                          aria-describedby="custom-gateway-status"
                          type="url"
                          value={customGatewayDraft}
                          onChange={(e) => setCustomGatewayDraft(e.target.value)}
                          onBlur={applyCustomGatewayDraft}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") applyCustomGatewayDraft();
                          }}
                          placeholder="https://my-gateway.workers.dev"
                          style={{ ...INPUT_STYLE, width: 240, maxWidth: "100%", minWidth: 0, padding: "6px 9px", fontSize: 12 }}
                        />
                        <span
                          id="custom-gateway-status"
                          role={customGatewayDraft.trim() !== "" && !customGatewayDraftCheck.ok ? "alert" : undefined}
                          style={{
                            fontSize: 11.5,
                            lineHeight: 1.35,
                            maxWidth: 320,
                            color: customGatewayDraft.trim() !== "" && !customGatewayDraftCheck.ok ? "var(--vermilion)" : "var(--muted)",
                          }}
                        >
                          {customGatewayDraft.trim() === ""
                            ? "No custom gateway in use."
                            : !customGatewayDraftCheck.ok
                              ? `${customGatewayDraftCheck.reason} No custom gateway in use.`
                              : activeGatewayHost
                                ? `In use: ${activeGatewayHost}`
                                : "Press Enter to use this gateway."}
                        </span>
                      </span>
                    )}
                  </>
                )}
              </div>

              {deferVault ? (
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ padding: "8px 14px", minHeight: 44, fontSize: 14 }}
                  onClick={() => setLoadVerifierVault(true)}
                >
                  Load my vault
                </button>
              ) : (
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                  <span style={{ fontSize: 12, color: "var(--muted)", fontFamily: "var(--font-mono)" }}>
                    {syncing
                      ? syncSlow
                        ? "Syncing… still reading the pool from Solana RPC. On a public RPC this can take a minute or more; nothing is stuck."
                        : "Syncing…"
                      : syncError
                        ? "Sync failed"
                        : ledger
                          ? wallet
                            ? `Synced · ${ledger.pool.nextSeq.toLocaleString("en-US")} pool notes · ${recoveredNotes.length} unspent in your vault`
                            : vaultStorageStatus === "passphrase_required" ? "Vault locked · Balance hidden" : "Pool synced · Vault not open"
                          : !wallet ? "Ready"
                            : mode === "permissions" && permissionsSubView === "verify"
                              ? "Vault open · Sync on demand"
                              : "Checking your Vault…"}
                    {lastSyncedAt && !syncing && !syncError ? ` · ${new Date(lastSyncedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}` : ""}
                  </span>
                  <button
                    type="button"
                    className="btn-secondary"
                    style={{ padding: "6px 9px", fontSize: 12 }}
                    onClick={() => void syncAll({ force: true })}
                    disabled={syncing || Boolean(opBusy)}
                    title="Refresh on-chain state"
                    aria-label="Refresh on-chain state"
                  >
                    <RefreshCw size={12} className={syncing ? "animate-spin" : undefined} />
                  </button>
                  {connectedPubkey ? (
                    <CopyableId
                      prefix={`${walletLabel ?? "Wallet"}:`}
                      value={connectedPubkey}
                      display={shortMintLabel(connectedPubkey)}
                      href={solscanAccountUrl(connectedPubkey, cluster) ?? undefined}
                      copyLabel="Copy connected Solana wallet address"
                      className="connected-wallet-chip"
                    />
                  ) : (
                    <button type="button" className="btn-primary" style={{ padding: "8px 14px", minHeight: 44, fontSize: 14 }} onClick={() => void handleConnectWallet(true)}>
                      <Wallet size={13} /> Connect Solana wallet
                    </button>
                  )}
                </div>
              )}
            </div>
          )}

          {showLiveWallet && !connectedPubkey && connectError && (
            <div className="wallet-connect-error" role="alert">
              <span>{connectError}</span>
              <Link href={appHref(sandboxHref, cluster)}>Try a payment without a wallet</Link>
            </div>
          )}

          {showLiveWallet && !syncError && discoveredAssets.some((asset) => asset.detailsUnavailable) && (
            <div id="wallet-token-error" role="status" className="empty-vault-notice" style={{ marginBottom: 16 }}>
              <span>
                Some token details could not be refreshed.
                {connectedPubkey && " Their public balances are hidden until you retry."}
              </span>
              <button type="button" className="btn-secondary" onClick={() => void syncAll({ force: true })} disabled={syncing || Boolean(opBusy)}>
                {syncing ? "Retrying…" : "Retry token sync"}
              </button>
            </div>
          )}

          {showLiveWallet && syncError && (
            <div
              id="wallet-sync-error"
              tabIndex={-1}
              role="alert"
              style={{
                marginBottom: 16,
                padding: "11px 14px",
                borderRadius: 6,
                border: "1px solid var(--vermilion)",
                background: "var(--vermilion-tint)",
                color: "var(--vermilion)",
                fontSize: 13,
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
              }}
            >
              <span style={{ flex: "1 1 270px" }}>
                <strong>Couldn’t update your Vault.</strong> {syncError}{" "}
                {lastSyncedAt ? "Balances may be out of date." : "Balances are unavailable."} Check wallet activity before repeating a payment.
              </span>
              <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "6px 11px" }} onClick={() => void syncAll({ force: true })} disabled={syncing}>
                {syncing ? "Retrying…" : "Retry sync"}
              </button>
            </div>
          )}

          {showLiveWallet && staleLedgerSeen && (
            <div
              role="alert"
              style={{
                marginBottom: 16,
                padding: "11px 14px",
                borderRadius: 6,
                border: "1.5px solid #c97a16",
                background: "rgba(201, 122, 22, 0.08)",
                fontSize: 13,
                lineHeight: 1.5,
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
              }}
            >
              <span style={{ flex: "1 1 320px" }}>
                <strong>Solana RPC answered with an older chain state than this wallet remembers.</strong> {STALE_LEDGER_EXPLANATION} After a
                reset the wallet accepts the next state the RPC returns, so reset only if you trust this RPC.
              </span>
              <button
                type="button"
                className="btn-secondary"
                style={{ fontSize: 12, padding: "6px 11px" }}
                disabled={syncing || Boolean(opBusy)}
                onClick={() => {
                  resetLedgerFloor(getVaultStorage(), cluster, AUDREN.programId, 0);
                  forgetReceivedRead(walletRecords(), cluster);
                  readLists();
                  staleRetryRef.current.attempts = 0;
                  setStaleLedgerSeen(false);
                  setOpError(null);
                  void syncAll({ force: true });
                }}
              >
                Reset remembered chain position
              </button>
            </div>
          )}

          {showLiveWallet && unjudgeable.length > 0 && (
            <div
              role="alert"
              style={{
                marginBottom: 16,
                padding: "11px 14px",
                borderRadius: 6,
                border: "1.5px solid #c97a16",
                background: "rgba(201, 122, 22, 0.08)",
                fontSize: 13,
                lineHeight: 1.5,
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
              }}
            >
              <span style={{ flex: "1 1 320px" }}>
                <strong>
                  {unjudgeable.length === 1 ? "An earlier payment" : `${unjudgeable.length} earlier payments`} can no longer be checked
                  ({unjudgeable.map((e) => e.attempts[e.attempts.length - 1].label).join("; ")}).
                </strong>{" "}
                The record was made at a later point of this pool&apos;s history than the pool shows now. Either the pool was re-created, and
                then the payment can never land; or this RPC is showing an older state, and then it might still land. While the record is kept,
                the wallet sends nothing. If you discard it, the wallet stops watching for that payment: should it land after all, a payment
                you make in the meantime could pay the same recipient twice.
              </span>
              <button
                type="button"
                className="btn-secondary"
                style={{ fontSize: 12, padding: "6px 11px" }}
                disabled={Boolean(opBusy)}
                onClick={() => {
                  void discardInDoubtSpends(settlementDeps(), unjudgeable.map((e) => e.nfHex)).then(
                    () => {
                      if (!isActiveWallet()) return;
                      setUnjudgeable([]);
                      guardShownRef.current = null;
                      setOpError(null);
                    },
                    (e) => setOpError(explainOperationError(e)),
                  );
                }}
              >
                {unjudgeable.length === 1 ? "Discard this record" : "Discard these records"}
              </button>
            </div>
          )}

          {showLiveWallet && vaultStorageStatus === "passphrase_required" && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleUnlockVault();
              }}
              style={{
                marginBottom: 16,
                padding: "13px 16px",
                borderRadius: 6,
                border: "1.5px solid var(--vault-rule)",
                background: "var(--vault-tint)",
                fontSize: 13,
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                gap: 10,
              }}
            >
              <span style={{ flex: "1 1 260px" }}>
                <strong>This Vault is locked with a passphrase.</strong> Type it to open the Vault in this browser. If you no longer have it,
                restore your recovery seed or backup under Seed &amp; backup. That erases what this browser stores for the locked Vault (its
                seed, the passphrase lock, contacts, saved claim links, Card counters and the records that keep a payment from being sent
                twice) and starts a Vault without a passphrase.
              </span>
              <input
                id="vault-unlock"
                name="vaultUnlockPassphrase"
                aria-label="Vault passphrase"
                type="password"
                autoComplete="off"
                value={vaultPassphraseInput}
                disabled={vaultPassphraseBusy || Boolean(opBusy)}
                onChange={(e) => { setVaultPassphraseInput(e.target.value); setVaultPassphraseNotice(null); }}
                placeholder="Vault passphrase"
                style={{ ...INPUT_STYLE, width: 220, maxWidth: "100%", fontSize: 12.5 }}
              />
              <button type="submit" className="btn-primary" style={{ fontSize: 12.5, padding: "7px 13px" }} disabled={vaultPassphraseBusy || !vaultPassphraseInput}>
                {vaultPassphraseBusy ? "Opening…" : "Unlock Vault"}
              </button>
              {vaultPassphraseNotice && !vaultPassphraseNotice.ok && (
                <span role="alert" style={{ flexBasis: "100%", color: "var(--vermilion)" }}>
                  {vaultPassphraseNotice.text}
                </span>
              )}
            </form>
          )}

          {showLiveWallet && mode === "permissions" && opError && (
            <div
              role="alert"
              style={{
                marginBottom: 16,
                padding: "11px 14px",
                borderRadius: 6,
                border: "1px solid var(--vermilion)",
                background: "var(--vermilion-tint)",
                color: "var(--vermilion)",
                fontSize: 13,
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                <AlertCircle size={15} style={{ flexShrink: 0 }} /> {opError}
              </span>
              <button
                type="button"
                className="btn-secondary"
                style={{ fontSize: 12, padding: "5px 10px" }}
                onClick={() => setOpError(null)}
              >
                Dismiss
              </button>
            </div>
          )}

          {!modeResolved ? (
            <div style={{ padding: 48, textAlign: "center", color: "var(--muted)", fontSize: 14 }}>
              <Loader2 size={18} className="animate-spin" style={{ display: "inline", marginRight: 8 }} />
              Initializing workspace…
            </div>
          ) : mode === "permissions" ? (
            <div id="mode-panel-permissions" role="tabpanel" aria-labelledby="mode-tab-permissions">
              {balancePreview ? (
                <BalancePreview key={`${cluster}:${balancePreview}`} id={balancePreview} cluster={cluster} />
              ) : (
                <DemoPermissionsView
                  key={`${cluster}:${urlSampleParam ?? "default"}`}
                  cluster={cluster}
                  rpc={rpc}
                  wallet={wallet}
                  keysRefusal={keysRefusal}
                  ledger={ledger}
                  publicBalanceReady={Boolean(connectedPubkey) && !balancesPending}
                  vaultStatus={vaultStorageStatus === "passphrase_required" || (vaultStorageStatus === "locked" && !wallet)
                    ? "locked" : vaultBalanceReady ? "ready" : syncError ? "unavailable" : "syncing"}
                  onVaultRead={publishVaultRead}
                  shieldedNotes={recoveredNotes}
                  allVaultNotes={allVaultNotes}
                  outgoingReceipts={outgoingReceipts}
                  contactBook={contactBook}
                  discoveredAssets={discoveredAssets}
                  subView={permissionsSubView}
                  onSubViewChange={(nextView) => {
                    setPermissionsSubViewOverride(nextView);
                    if (nextView !== "verify") setAuditorAutoVerifyNonce(0);
                    const params = new URLSearchParams(searchParams.toString());
                    params.set("mode", "permissions");
                    params.set("view", nextView);
                    router.replace(`/demo/?${params.toString()}`, { scroll: false });
                  }}
                  auditorDraftInput={auditorDraftInput}
                  onAuditorDraftInputChange={(value) => {
                    setAuditorAutoVerifyNonce(0);
                    setAuditorDraftInput(value);
                  }}
                  auditorDraftRecipient={auditorDraftRecipient}
                  onAuditorDraftRecipientChange={(value) => {
                    setAuditorAutoVerifyNonce(0);
                    setAuditorDraftRecipient(value);
                  }}
                  auditorAutoVerifyNonce={auditorAutoVerifyNonce}
                  onInspectInVerifier={(payload) => {
                    setAuditorDraftInput(payload);
                    setAuditorDraftRecipient("");
                    setAuditorAutoVerifyNonce((n) => n + 1);
                    setPermissionsSubViewOverride("verify");
                    const params = new URLSearchParams(searchParams.toString());
                    params.set("mode", "permissions");
                    params.set("view", "verify");
                    router.replace(`/demo/?${params.toString()}`, { scroll: false });
                  }}
                  initialSample={searchParams.get("sample")}
                  onAddCustomMint={handleAddCustomMint}
                  onSaveRecoveredOutgoing={(recs) => {
                    const res = saveOutgoingReceipts(walletRecords(), cluster, [...loadOutgoingReceipts(walletRecords(), cluster), ...recs]);
                    showOutgoingReceipts(res.saved);
                    return { persisted: res.persisted && getVaultStorage() !== null, leftOut: res.leftOut };
                  }}
                  onSwitchCluster={setCluster}
                />
              )}
            </div>
          ) : mode === "sandbox" ? (
            <div id="mode-panel-sandbox" role="tabpanel" aria-labelledby="mode-tab-sandbox">
              <DemoSandboxView
                onRunCardTap={runLocalCardDemoTap}
                onRunContactChannel={runContactChannelDemo}
                cardDemoCount={cardDemoCount}
              />
            </div>
          ) : (
            /* ==================== MODE 1: LIVE WALLET VAULT ==================== */
            <div id="mode-panel-wallet" role="tabpanel" aria-labelledby="mode-tab-wallet" style={{ display: "flex", flexDirection: "column", gap: 20 }}>
              {/* Storage blocked / unsaved seed guard */}
              {keysRefusal && (
                <div
                  role="alert"
                  style={{
                    padding: "12px 16px",
                    borderRadius: 6,
                    border: "1.5px solid var(--vermilion)",
                    background: "var(--vermilion-tint)",
                    color: "var(--vermilion)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    fontSize: 13,
                  }}
                >
                  <div>
                    {vaultStorageStatus === "locked" ? (
                      <>
                        <strong>This browser holds encrypted Vault data it cannot open.</strong> The key record, this browser&apos;s device key
                        or the stored seed is missing or damaged, or the key record belongs to an earlier key. Nothing was overwritten. A
                        temporary Vault with a new seed is active for this tab only. Restoring your recovery seed or backup under Seed &amp; backup
                        erases the unreadable data (including Card counters and the records that keep a payment from being sent twice) and starts
                        a new Vault; or copy the temporary seed before shielding funds.
                      </>
                    ) : (
                      <>
                        <strong>Protected browser storage is unavailable:</strong> Your recovery seed lives only in memory for this tab and is never
                        written to disk unencrypted. Copy it or download an encrypted backup before shielding real funds. Paying from a Spending
                        Card is turned off here, because its one-time signatures need a stored counter. The records that keep a payment from
                        being sent twice also live only in this tab: after a reload, wait a few minutes before repeating a payment whose
                        outcome you did not see.
                      </>
                    )}
                  </div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                    <WalletCopyButton label="Copy recovery seed" scope={walletId} read={() => seedHex} sensitive style={{ fontSize: 12, padding: "7px 11px" }} />
                    <button type="button" className="btn-primary" style={{ fontSize: 12, padding: "7px 11px" }} onClick={() => setSeedBackupAck(true)}>
                      I saved my seed or encrypted backup
                    </button>
                  </div>
                </div>
              )}

              {[...vaultScanNotices(vaultScan), ...swapLookupNotices(failedSwapLookups)].map((notice) => (
                <p key={notice} role="status" className="empty-vault-notice" style={{ margin: 0 }}>{notice}</p>
              ))}

              {/* Unresolved shielded notes hint */}
              {unresolvedShieldedNotes.length > 0 && (
                <div
                  style={{
                    padding: "11px 16px",
                    borderRadius: 6,
                    border: "1px solid var(--vault-rule)",
                    background: "var(--vault-tint)",
                    color: "var(--ink)",
                    fontSize: 13,
                  }}
                >
                  <strong>{unresolvedShieldedNotes.length} shielded note{unresolvedShieldedNotes.length === 1 ? "" : "s"} whose token could not be confirmed:</strong>{" "}
                  Nothing is lost. Refresh the Vault to read the token list again. If this stays, paste the token&apos;s Solana mint address in{" "}
                  <strong>Your assets</strong> below to view its balance and spend it.
                </div>
              )}

              {/* How earlier payments ended, and which ones are still open. The same in every tab and after a reload. */}
              {news.length + openNotices.length + clusterPendingDefiTickets.length > 0 && (
                <div ref={noticesArea} style={{ display: "grid", gap: 10 }}>
                  {news.map(({ id, text }) => (
                    <div key={id} role="alert" style={NOTICE_STYLE}>
                      <div style={{ flex: "1 1 320px" }}>{text}</div>
                      <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "7px 12px" }} onClick={() => void dismissNotice(id)}>
                        Dismiss
                      </button>
                    </div>
                  ))}
                  {openNotices.map(({ id, text }) => (
                    <div key={id} role="status" style={NOTICE_STYLE}>
                      {text}
                    </div>
                  ))}

                  {/* Pending DeFi Ticket Recovery Banners (supports multiple outstanding tickets) */}
                  {clusterPendingDefiTickets.map((tkt) => (
                    <div
                      key={tkt.ticketAddress}
                      role="alert"
                      style={NOTICE_STYLE}
                    >
                      <div>
                        <strong>Pending swap ({tkt.srcSymbol} → {tkt.dstSymbol}):</strong>{" "}
                        Escrow{" "}
                        <CopyableId
                          value={tkt.ticketAddress}
                          display={shortMintLabel(tkt.ticketAddress)}
                          href={solscanAccountUrl(tkt.ticketAddress, cluster) ?? undefined}
                          copyLabel="Copy DeFi escrow ticket address"
                        />{" "}
                        {swapNoticeText(tkt, notices.live.includes(spendRecordId(tkt.nf1Hex)))}
                      </div>
                      <button
                        type="button"
                        className="btn-primary"
                        style={{ fontSize: 12, padding: "7px 12px" }}
                        onClick={() => (connectedPubkey ? void handleCancelSwap(tkt) : void handleConnectWallet())}
                        disabled={Boolean(opBusy)}
                      >
                        {connectedPubkey ? "Cancel swap" : "Connect wallet to cancel"}
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {/* Incoming Bearer Claim Link Banner (auto-opened on #claim= URL when not already on Claim Links tab) */}
              {validClaim && walletTab !== "links" && (
                <div
                  style={{
                    padding: "13px 16px",
                    borderRadius: 6,
                    border: "1.5px solid var(--vault-rule)",
                    background: "var(--vault-tint)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    fontSize: 13,
                  }}
                >
                  <div>
                    <strong>Private claim link detected:</strong>{" "}
                    {claimInspection ? (
                      (() => {
                        const n = claimInspection.unspentNotes[0];
                        const match = noteAssets.get(n.assetId);
                        const fee = activeClaimFeePreview && match && activeClaimFeePreview.mint === quoteMintForAsset(match) ? activeClaimFeePreview.feeLam : 0n;
                        const net = n.amount > fee ? n.amount - fee : 0n;
                        return (
                          <span>
                            {claimInspection.unspentNotes.length} unspent note{claimInspection.unspentNotes.length === 1 ? "" : "s"} ·{" "}
                            <strong>
                              {match ? `${formatBalance(n.amount, match.decimals)} ${tokenLabel(match)}` : `${n.amount.toString()} base units`}
                            </strong>
                            {fee > 0n && match
                              ? ` (est. net after Gateway fee: ${formatBalance(net, match.decimals)} ${tokenLabel(match)}) `
                              : " ready to claim into your private Vault. "}
                            <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                            {match && fee > 0n && (
                              <GatewayFeeWarning
                                verdict={previewVerdict(activeClaimFeePreview, match, "", net > 0n ? net : undefined)}
                                asset={feeAssetOf(match)}
                              />
                            )}
                          </span>
                        );
                      })()
                    ) : (
                      <span>{claimLinkText(claimLook, claimLinkInput, networkName)}</span>
                    )}
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      type="button"
                      className="btn-primary"
                      style={{ fontSize: 12, padding: "7px 12px" }}
                      onClick={() => selectWalletTab("links")}
                    >
                      Review &amp; claim
                    </button>
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ fontSize: 12, padding: "7px 12px" }}
                      onClick={() => {
                        setClaimLinkInput("");
                        clearClaimFragment();
                      }}
                    >
                      Dismiss
                    </button>
                  </div>
                </div>
              )}

              {/* A gateway address that arrived in a link is applied only after the user confirms its full origin. */}
              {pendingLinkedGateway && !(submissionMode === "custom" && activeGatewayUrl === pendingLinkedGateway.baseUrl) && (
                <div
                  role="alert"
                  style={{
                    padding: "12px 16px",
                    borderRadius: 6,
                    border: "1.5px solid #c97a16",
                    background: "rgba(201, 122, 22, 0.08)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    fontSize: 13,
                  }}
                >
                  <div style={{ minWidth: 0 }}>
                    <strong>This link asks you to use a third-party gateway:</strong>{" "}
                    <code style={{ wordBreak: "break-all" }}>{pendingLinkedGateway.baseUrl}</code>
                    <div style={{ marginTop: 3, color: "var(--ink-secondary)" }}>
                      It would relay your payments and set its own fee. It is not operated by Audren. Nothing is sent to it unless you choose it.
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ fontSize: 12, padding: "7px 12px" }}
                      onClick={() => {
                        setCustomGatewayDraft(pendingLinkedGateway.baseUrl);
                        setCustomGatewayUrl(pendingLinkedGateway.baseUrl);
                        setSubmissionMode("custom");
                        dismissLinkedGateway();
                      }}
                    >
                      Use {pendingLinkedGateway.host}
                    </button>
                    <button
                      type="button"
                      className="btn-primary"
                      style={{ fontSize: 12, padding: "7px 12px" }}
                      onClick={dismissLinkedGateway}
                    >
                      Keep current route
                    </button>
                  </div>
                </div>
              )}
              {rejectedLinkedGatewayReason && (
                <div
                  role="alert"
                  style={{
                    padding: "12px 16px",
                    borderRadius: 6,
                    border: "1.5px solid #c97a16",
                    background: "rgba(201, 122, 22, 0.08)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    fontSize: 13,
                  }}
                >
                  <div>
                    <strong>The gateway address in this link was ignored.</strong> {rejectedLinkedGatewayReason}
                  </div>
                  <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "7px 12px" }} onClick={dismissLinkedGateway}>
                    Dismiss
                  </button>
                </div>
              )}

              {/* Pending Direct Self-Pay Burner Recovery Banner (strictly gated on active cluster!) */}
              {pendingBurner && pendingBurner.cluster === cluster && (
                <div
                  style={{
                    padding: "12px 16px",
                    borderRadius: 6,
                    border: "1.5px solid #c97a16",
                    background: "rgba(201, 122, 22, 0.08)",
                    display: "flex",
                    flexWrap: "wrap",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 10,
                    fontSize: 13,
                  }}
                >
                  <div>
                    <strong>Recoverable Direct Self-Pay session:</strong> Temporary signer{" "}
                    <CopyableId
                      value={pendingBurner.pubkey}
                      display={shortMintLabel(pendingBurner.pubkey)}
                      href={solscanAccountUrl(pendingBurner.pubkey, cluster) ?? undefined}
                      copyLabel="Copy temporary signer address"
                    />
                    {[
                      pendingBurner.held && pendingBurner.held.lamports > 0n && ` holds ${formatBalance(pendingBurner.held.lamports, 9)} SOL`,
                      (pendingBurner.held?.buffer || pendingBurner.held?.proofState) && " has an open proof account whose rent is refundable",
                    ].filter(Boolean).join(" and")}
                    {". What it holds goes back to "}
                    {shortMintLabel(pendingBurner.owner)}, the wallet that paid it.
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      type="button"
                      className="btn-primary"
                      style={{ fontSize: 12, padding: "7px 12px" }}
                      onClick={() => void handleRecoverPendingBurner()}
                      disabled={Boolean(opBusy)}
                    >
                      Recover SOL & close buffer
                    </button>
                    <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "7px 12px" }} onClick={handleClearEmptyBurner} disabled={Boolean(opBusy)}>
                      Clear if empty
                    </button>
                  </div>
                </div>
              )}

              {/* Shielded Balances + Shareable Address + Seed Backup Strip */}
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 320px), 1fr))", gap: 16 }}>
                <div style={{ background: "var(--sheet)", border: "1px solid var(--rule)", borderRadius: 6, padding: 20 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 12 }}>
                    <strong id="wallet-assets" tabIndex={-1} style={{ fontSize: 14.5, scrollMarginTop: 84 }}>Your assets</strong>
                    {hiddenAssetCount > 0 || showEmptyAssets ? (
                      <button
                        type="button"
                        onClick={() => {
                          setShowEmptyAssets(!showEmptyAssets);
                          setAssetFilterQuery("");
                        }}
                        style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 12, color: "var(--vault)", textDecoration: "underline" }}
                      >
                        {showEmptyAssets ? "Show fewer" : `Show all (+${hiddenAssetCount} more)`}
                      </button>
                    ) : (
                      <span style={{ fontSize: 11.5, color: "var(--muted)" }}>Loaded from your wallet</span>
                    )}
                  </div>
                  {!showEmptyAssets && hiddenBalances > 0 && (
                    <div style={{ fontSize: 12.5, color: "var(--muted)", marginBottom: 8 }}>
                      {hiddenBalances} more {hiddenBalances === 1 ? "balance" : "balances"} in unverified tokens. Choose Show all to check the mint addresses.
                    </div>
                  )}
                  {showEmptyAssets && (assetsWithShielded.length > 8 || assetFilterQuery.length > 0) && (
                    <input
                      name="assetFilterQuery"
                      aria-label="Filter assets by symbol or mint"
                      type="text"
                      value={assetFilterQuery}
                      onChange={(e) => setAssetFilterQuery(e.target.value)}
                      placeholder="Filter by symbol or mint…"
                      style={{ ...INPUT_STYLE, marginBottom: 8, fontSize: 12, padding: "7px 10px" }}
                    />
                  )}
                  <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 280, overflowY: "auto" }}>
                    {showEmptyAssets && assetFilterQuery.trim() && visibleVaultAssets.length === 0 && (
                      <div role="status" style={{ fontSize: 13 }}>
                        No asset matches this search.{" "}
                        <button type="button" className="wallet-text-action" onClick={() => setAssetFilterQuery("")}>Clear search</button>
                      </div>
                    )}
                    {visibleVaultAssets.map((a) => {
                      const active = draftAsset?.assetKey === a.assetKey;
                      return (
                        <button
                          key={a.assetKey}
                          type="button"
                          disabled={Boolean(opBusy)}
                          aria-pressed={active}
                          onClick={() => selectWalletAsset(a.assetKey)}
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            padding: "9px 11px",
                            borderRadius: 4,
                            border: active ? "1.5px solid var(--vault)" : "1px solid var(--rule)",
                            background: active ? "var(--vault-tint)" : "var(--paper)",
                            cursor: "pointer",
                            textAlign: "left",
                          }}
                        >
                          <div>
                            <div style={{ fontWeight: 600, fontSize: 13.5, color: active ? "var(--vault)" : "var(--ink)" }}>
                              {a.symbol}{" "}
                              {!a.isNativeSol && !a.verified && (
                                <span
                                  title="This name was chosen by the token's creator. Check the mint address before trusting it."
                                  style={{ fontSize: 10.5, fontWeight: 600, color: "#9a5b0c", border: "1px solid #c97a16", borderRadius: 3, padding: "0 4px", marginRight: 4 }}
                                >
                                  unverified
                                </span>
                              )}
                              {!a.isNativeSol && (
                                <span style={{ fontSize: 10.5, fontFamily: "var(--font-mono)", color: "var(--muted)", fontWeight: 400 }}>
                                  {a.symbol !== shortMintLabel(a.mint) ? shortMintLabel(a.mint) : ""}
                                  {a.isToken2022
                                    ? `${a.symbol !== shortMintLabel(a.mint) ? " · " : ""}T22${a.transferFeeBps && !a.transferFeeEpochUnknown && !a.detailsUnavailable ? ` ${(a.transferFeeBps / 100).toFixed(2)}%` : ""}`
                                    : ""}
                                </span>
                              )}
                            </div>
                            <div style={{ fontSize: 11.5, color: "var(--muted)" }}>
                              Public:{" "}
                              {!connectedPubkey ? "—" : balancesPending ? "Checking…" : a.balanceUnavailable
                                ? "Unavailable"
                                : formatBalance(a.publicBalance, a.decimals, 4)}
                            </div>
                          </div>
                          <div style={{ textAlign: "right" }}>
                            <div style={{ fontFamily: "var(--font-mono)", fontWeight: 600, fontSize: 13.5, color: a.shieldedBalance > 0n ? "var(--vault)" : "var(--ink)" }}>
                              {shieldedText(a, 4)}
                            </div>
                            <div style={{ fontSize: 11, color: "var(--muted)" }}>Shielded</div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                  <div style={{ marginTop: 10 }}>
                    <MintField key={cluster} name="customAssetMint" disabled={Boolean(opBusy)} add={addWalletMint} />
                  </div>
                </div>

                <div style={{ background: "var(--sheet)", border: "1px solid var(--rule)", borderRadius: 6, padding: 20, display: "flex", flexDirection: "column", gap: 11 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                    <strong style={{ fontSize: 14.5 }}>Your private receiving address</strong>
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ padding: "5px 10px", fontSize: 12 }}
                      id="seed-backup-toggle"
                      disabled={restoring || vaultPassphraseBusy}
                      aria-expanded={showSeedTools}
                      onClick={() => {
                        if (showSeedTools) {
                          clearRestoreChoice();
                          setImportSeedInput("");
                          setBackupPassword("");
                          setVaultPassphraseCurrent("");
                          setConfirmPassphrase("");
                          if (vaultStorageStatus === "ready") setVaultPassphraseInput("");
                        }
                        setShowSeedTools((v) => !v);
                      }}
                    >
                      <KeyRound size={12} /> {showSeedTools ? "Hide backup" : "Seed & backup"}
                    </button>
                  </div>
                  <div style={{ fontFamily: fullAddr ? "var(--font-mono)" : undefined, fontSize: 12, wordBreak: fullAddr ? "break-all" : undefined, padding: "9px 11px", background: "var(--paper)", borderRadius: 4, border: "1px solid var(--rule)" }}>
                    {fullAddr ? shortHash(fullAddr, 22, 16) : wallet && keysRefusal ? keysRefusal : vaultStorageStatus === "passphrase_required" ? "Unlock your Vault to see your receiving address." : "Opening your Vault…"}
                  </div>
                  {fullAddr && <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                    <WalletCopyButton label="Copy receiving address" value={fullAddr} style={{ fontSize: 12.5, padding: "7px 12px" }} />
                  </div>}
                  {!(wallet && keysRefusal) && <p style={{ margin: 0, fontSize: 12.5, color: "var(--muted)", lineHeight: 1.5 }}>
                    Share this address to receive private payments. It works right away, needs no registration and does not show your public Solana wallet.
                  </p>}
                  {fullAddr && connectedPubkey && (
                    <ReceivingDirectory
                      state={directoryState}
                      solanaAddress={connectedPubkey}
                      shortAddress={compactAddr}
                      canSign={Boolean(getInjectedWallet()?.provider.signMessage)}
                      review={directoryReview}
                      onReview={setDirectoryReview}
                      onRegister={() => void handleRegisterReceivingKeys()}
                      onSwitchOff={() => void handleSwitchOffReceivingKeys()}
                      disabled={Boolean(opBusy)}
                    />
                  )}

                  {showSeedTools && (
                    <fieldset className="vault-tools" disabled={Boolean(opBusy) || vaultStorageStatus === "opening" || vaultPassphraseBusy} aria-label="Backup and restore" style={{ minWidth: 0, margin: "4px 0 0", padding: "12px 0 0", border: 0, borderTop: "1px solid var(--rule)", display: "flex", flexDirection: "column", gap: 8, fontSize: 12.5 }}>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                        <WalletCopyButton label="Copy 32-byte recovery seed" scope={walletId} read={() => seedHex} sensitive style={{ fontSize: 12, padding: "7px 11px" }} />
                        <span style={{ fontSize: 11.5, color: "var(--muted)" }}>
                          Encrypted backup also saves contacts, Claim Links, receipts and your list of Cards.
                        </span>
                      </div>
                      <p style={{ margin: 0, fontSize: 11.5, color: "var(--muted)", lineHeight: 1.5 }}>
                        {!wallet
                          ? "Unlock the Vault to copy your seed or export a backup. Restoring replaces the saved Vault on this browser."
                          : seedPersisted
                          ? vaultPassphraseOn
                            ? "This browser stores your seed and wallet records encrypted, and opens them only after you type your passphrase. Code running on this site while the Vault is open can still use them, and a copy of the browser profile can be attacked by guessing the passphrase. Keep your own backup."
                            : "This browser stores your seed and wallet records encrypted under a key it holds and will not hand to page scripts. That keeps them out of plain page storage and away from scripts or extensions that read it. Someone who can read this browser's profile on disk can still recover them, and so can code running on this site. Clearing site data erases the key. Keep your own backup."
                          : "Your seed is held in memory for this tab only and is never written to disk unencrypted. Keep your own backup."}
                      </p>
                      {vaultStorageStatus === "ready" && (
                        <div style={{ display: "flex", flexDirection: "column", gap: 6, padding: "9px 11px", border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)" }}>
                          <strong style={{ fontSize: 12.5 }}>Passphrase lock (optional)</strong>
                          <span style={{ fontSize: 11.5, color: "var(--muted)", lineHeight: 1.5 }}>
                            {vaultPassphraseOn
                              ? "On. This browser opens the Vault only after the passphrase is typed."
                              : "Off. With a passphrase, the wallet data is sealed again under a new key and opens only with the passphrase."}{" "}
                            Whoever holds a copy of the browser profile can try passphrases without limit, so use a long one. {PASSPHRASE_LIMIT_NOTE}{" "}
                            Key derivation: {VAULT_PASSPHRASE_KDF.name}-{VAULT_PASSPHRASE_KDF.hash}, {VAULT_PASSPHRASE_KDF.iterations.toLocaleString("en-US")} iterations.
                            A forgotten passphrase cannot be recovered; your seed or backup restores the Vault.
                          </span>
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                            {vaultPassphraseOn && (
                              <input
                                name="vaultPassphraseCurrent"
                                aria-label="Current Vault passphrase"
                                type="password"
                                autoComplete="off"
                                value={vaultPassphraseCurrent}
                                onChange={(e) => setVaultPassphraseCurrent(e.target.value)}
                                placeholder="Current passphrase"
                                style={{ ...INPUT_STYLE, flex: "1 1 150px", fontSize: 12 }}
                              />
                            )}
                            <input
                              name="vaultPassphraseNew"
                              aria-label={vaultPassphraseOn ? "New Vault passphrase" : "Vault passphrase"}
                              type="password"
                              autoComplete="off"
                              value={vaultPassphraseInput}
                              onChange={(e) => {
                                setVaultPassphraseInput(e.target.value);
                                setVaultPassphraseNotice(null);
                              }}
                              placeholder={vaultPassphraseOn ? "New passphrase" : `Passphrase (${MIN_VAULT_PASSPHRASE_LENGTH}+ characters)`}
                              style={{ ...INPUT_STYLE, flex: "1 1 150px", fontSize: 12 }}
                            />
                            {vaultPassphraseInput && (
                              <input
                                name="vaultPassphraseConfirm"
                                aria-label="Confirm new Vault passphrase"
                                type="password"
                                autoComplete="off"
                                value={confirmPassphrase}
                                onChange={(e) => setConfirmPassphrase(e.target.value)}
                                placeholder="Repeat new passphrase"
                                aria-invalid={Boolean(confirmPassphrase) && passphraseMismatch}
                                aria-describedby={passphraseTooShort || (confirmPassphrase && passphraseMismatch) ? "vault-confirm-error" : undefined}
                                style={{ ...INPUT_STYLE, flex: "1 1 150px", fontSize: 12 }}
                              />
                            )}
                            <button
                              type="button"
                              className="btn-secondary"
                              style={{ whiteSpace: "nowrap", fontSize: 12, padding: "7px 11px" }}
                              disabled={vaultPassphraseBusy || Boolean(opBusy) || passphraseMismatch || passphraseTooShort || (vaultPassphraseOn && !vaultPassphraseCurrent)}
                              onClick={() => void handleChangeVaultPassphrase(vaultPassphraseInput)}
                            >
                              {vaultPassphraseBusy ? "Working…" : vaultPassphraseOn ? "Change passphrase" : "Lock with passphrase"}
                            </button>
                            {vaultPassphraseOn && (
                              <button
                                type="button"
                                className="btn-secondary"
                                style={{ whiteSpace: "nowrap", fontSize: 12, padding: "7px 11px" }}
                                disabled={vaultPassphraseBusy || Boolean(opBusy) || !vaultPassphraseCurrent}
                                onClick={() => void handleChangeVaultPassphrase(null)}
                              >
                                Remove passphrase
                              </button>
                            )}
                          </div>
                          {vaultPassphraseInput && (passphraseTooShort || (confirmPassphrase && passphraseMismatch)) && (
                            <span id="vault-confirm-error" role="status" className="wallet-field-error">
                              {passphraseTooShort ? `Use at least ${MIN_VAULT_PASSPHRASE_LENGTH} characters.` : "The new passphrases don’t match."}
                            </span>
                          )}
                          {vaultPassphraseNotice && (
                            <span ref={passphraseStatus} role={vaultPassphraseNotice.ok ? "status" : "alert"} style={{ fontSize: 11.5, color: vaultPassphraseNotice.ok ? "var(--vault)" : "var(--vermilion)" }}>
                              {vaultPassphraseNotice.text}
                            </span>
                          )}
                        </div>
                      )}
                      {wallet && !keysRefusal && <WatchOnlyKeyExport wallet={wallet} disabled={Boolean(opBusy)} />}
                      {wallet && !keysRefusal && (
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                          <WalletCopyButton label="Copy Merchant Incoming Key (audivk1…)" scope={walletId} read={() => wallet.exportIvk().toBech32()} sensitive style={{ fontSize: 12, padding: "6px 10px" }} />
                          <span style={{ fontSize: 11.5, color: "var(--muted)" }}>
                            Read-only (cannot spend). Only proving one payment? Use{" "}
                            <button
                              type="button"
                              onClick={() => switchMode("permissions", "share")}
                              style={{ background: "none", border: "none", padding: 0, color: "var(--vault)", textDecoration: "underline", cursor: "pointer", fontSize: 11.5, fontWeight: 600 }}
                            >
                              Permissions → Share TX (audtx1…)
                            </button>{" "}
                            instead of sharing full wallet history.
                          </span>
                        </div>
                      )}
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <input
                          name="backupPassword"
                          aria-label="Backup passphrase"
                          type="password"
                          value={backupPassword}
                          onChange={(e) => {
                            clearRestoreChoice();
                            setBackupPassword(e.target.value);
                          }}
                          placeholder="Backup passphrase (8+ chars)"
                          style={{ ...INPUT_STYLE, flex: "1 1 160px", fontSize: 12 }}
                        />
                        <button type="button" className="btn-secondary" style={{ whiteSpace: "nowrap", fontSize: 12, padding: "7px 11px" }} disabled={!wallet || !seedHex} onClick={handleExportEncryptedBackup}>
                          <Download size={12} /> Export
                        </button>
                        <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "7px 11px" }}
                          onClick={() => {
                            if (!backupPassword.trim()) {
                              clearRestoreChoice();
                              setBackupError("Enter the backup passphrase, then choose the backup file.");
                              document.querySelector<HTMLInputElement>('[name="backupPassword"]')?.focus();
                            } else importFile.current?.click();
                          }}
                        >
                          <Upload size={12} /> Import
                        </button>
                        <input
                          ref={importFile}
                          name="importBackupFile"
                          type="file"
                          accept=".json"
                          hidden
                          onChange={(e) => {
                            handleImportEncryptedBackup(e.target.files?.[0] ?? null);
                            e.target.value = "";
                          }}
                        />
                      </div>
                      <div style={{ display: "flex", gap: 6 }}>
                        <input
                          name="importSeedInput"
                          aria-label="Restore from 64-hex seed"
                          type="password"
                          value={importSeedInput}
                          onChange={(e) => {
                            setImportSeedInput(e.target.value);
                            clearRestoreChoice();
                          }}
                          placeholder="Restore from 64-hex seed…"
                          style={{ ...INPUT_STYLE, flex: 1, minWidth: 0, fontSize: 12, fontFamily: "var(--font-mono)" }}
                        />
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ whiteSpace: "nowrap", fontSize: 12, padding: "7px 11px" }}
                          disabled={!importSeedInput.trim()}
                          onClick={() => {
                            clearRestoreChoice();
                            try {
                              parseSeedHex(importSeedInput);
                              setPendingBackupFile(null);
                              setConfirmOverwriteSeed("seed");
                              setOpError(null);
                            } catch (e) {
                              setBackupError(explainOperationError(e));
                            }
                          }}
                        >
                          Restore seed
                        </button>
                      </div>
                      {backupError && <div ref={backupStatus} role="alert" className="wallet-field-error">{backupError}</div>}
                      {confirmOverwriteSeed && (
                        <div
                          ref={restorePrompt}
                          tabIndex={-1}
                          role="alert"
                          style={{
                            padding: "9px 11px",
                            borderRadius: 4,
                            border: "1px solid var(--vermilion)",
                            background: "var(--vermilion-tint)",
                            color: "var(--vermilion)",
                            fontSize: 12,
                            display: "flex",
                            flexWrap: "wrap",
                            justifyContent: "space-between",
                            alignItems: "center",
                            gap: 8,
                          }}
                        >
                          <span>
                            {confirmOverwriteSeed === "backup" && pendingBackupFile
                              ? <>Restore <strong style={{ overflowWrap: "anywhere" }}>{pendingBackupFile.name}</strong> and replace this browser&apos;s Vault? </>
                              : <>Replace this browser&apos;s Vault with the recovery seed you entered? </>}
                            Make sure you backed up the current seed first.
                            {vaultStorageStatus === "locked" || vaultStorageStatus === "passphrase_required"
                              ? `${vaultStorageStatus === "locked" ? " The stored Vault cannot be opened, so restoring" : " The stored Vault is locked. Unlock it with its passphrase instead if you can: restoring"} erases everything this browser stores for it: its seed, the passphrase lock, contacts, saved claim links, Card counters and the records that keep a payment from being sent twice. If a Direct Self-Pay payment was interrupted, the only key to the SOL left in it is erased too, and no seed or backup brings it back. If a payment from that Vault may still be unresolved, wait for it before paying again.`
                              : " Records of the wallet you replace stay stored under that wallet and return if you restore its seed again."}
                          </span>
                          <div style={{ display: "flex", gap: 6 }}>
                            <button
                              type="button"
                              className="btn-primary"
                              style={{ fontSize: 11.5, padding: "5px 10px" }}
                              onClick={async () => {
                                if (opBusy || vaultPassphraseBusy) return;
                                setRestoring(true);
                                setOpError(null);
                                setBackupError(null);
                                setOpSuccess(null);
                                try {
                                  if (confirmOverwriteSeed === "backup") {
                                    if (pendingBackupFile) await executeImportEncryptedBackup(pendingBackupFile);
                                    return;
                                  }
                                  const parsedSeed = parseSeedHex(importSeedInput);
                                  const clean = bytesToHex(parsedSeed);
                                  const restoredWalletId = bytesToHex(digestToBytes(AudrenWallet.fromSeed(parsedSeed).ownerPk));
                                  const sameSeed = clean.toLowerCase() === seedHex.toLowerCase();
                                  const persisted = await runExclusive(
                                    walletRestoreGenLockName(restoredWalletId),
                                    async () => {
                                      const vaultStorage = await storageForRestoredSeed();
                                      const scoped = vaultStorage ? walletScopedStorage(vaultStorage, restoredWalletId) : null;
                                      // Advance restore generation BEFORE activating the restored seed so prior local
                                      // Spending Card provenance for this wallet is invalidated atomically.
                                      startWalletRestore(scoped);
                                                                  const stored = await storeSeedInVault(clean);
                                      if (stored) loadedSeedRef.current = clean;
                                      return stored;
                                    },
                                  );
                                  resetWalletScopedState();
                                  setSeedHex(clean);
                                  if (sameSeed) setSeedRestoreNonce((n) => n + 1);
                                  setSeedPersisted(persisted);
                                  setImportSeedInput("");
                                  setBackupPassword("");
                                  clearRestoreChoice();
                                  const restored = restoredSeedMessage(persisted, "seed");
                                  setOpSuccess({
                                    title: restored.title,
                                    signatures: [],
                                    detail:
                                      `${restored.reload}${restored.reload && " "}Syncing shielded notes from Solana… Any active Spending Cards restored from seed are reclaim-only so one-time signatures are never reused.`,
                                  });
                                } catch (e) {
                                  setBackupError(explainOperationError(e));
                                } finally {
                                  setRestoring(false);
                                }
                              }}
                            >
                              {restoring ? "Restoring…" : confirmOverwriteSeed === "backup" ? "Replace Vault from file" : "Replace Vault from seed"}
                            </button>
                            <button
                              type="button"
                              className="btn-secondary"
                              style={{ fontSize: 11.5, padding: "5px 10px" }}
                              onClick={clearRestoreChoice}
                            >
                              Cancel
                            </button>
                          </div>
                        </div>
                      )}
                    </fieldset>
                  )}
                </div>
              </div>

              {/* Freeze the terms while the wallet is preparing or signing a payment. */}
              <div style={{ minWidth: 0, margin: 0, background: "var(--sheet)", border: "1px solid var(--rule)", borderRadius: 6, padding: 24 }}>
                <div
                  id="actions"
                  tabIndex={-1}
                  role="tablist"
                  aria-label="Vault actions"
                  style={{ display: "flex", flexWrap: "wrap", gap: 6, borderBottom: "1px solid var(--rule)", paddingBottom: 14, marginBottom: 18 }}
                >
                  {(
                    [
                      ["deposit", "Shield", ArrowDownToLine],
                      ["send", "Private Send", Send],
                      ["links", "Claim Links", Link2],
                      ["card", "Spending Card", CreditCard],
                      ["defi", "Private DeFi", ArrowLeftRight],
                      ["exit", "Withdraw", ArrowUpFromLine],
                    ] as const
                  ).map(([id, label, Icon]) => (
                    <button
                      key={id}
                      id={`wallet-tab-${id}`}
                      disabled={Boolean(opBusy) || !wallet}
                      type="button"
                      role="tab"
                      aria-selected={walletTab === id}
                      aria-controls={walletTab === id ? `wallet-panel-${id}` : undefined}
                      tabIndex={walletTab === id ? 0 : -1}
                      className={walletTab === id ? "btn-primary" : "btn-secondary"}
                      style={{ padding: "8px 13px", fontSize: 13 }}
                      onClick={() => selectWalletTab(id)}
                      onKeyDown={selectTabWithKey}
                    >
                      <Icon size={14} aria-hidden="true" /> {label}
                    </button>
                  ))}
                </div>

                {/* Global Operation Status Banner */}
                <div ref={operationBanner} className="wallet-operation">
                {operationBusy && (
                  <div role="status" aria-live="polite" style={{ marginBottom: 14, padding: 12, borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", color: "var(--vault)", fontSize: 13, display: "flex", alignItems: "center", gap: 8 }}>
                    <Loader2 size={15} className="animate-spin" /> <span>{operationBusy}</span>
                  </div>
                )}
                {opError && (
                  <div role="alert" style={{ marginBottom: 14, padding: 12, borderRadius: 4, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", color: "var(--vermilion)", fontSize: 13, display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
                    <div style={{ display: "flex", gap: 8, flex: "1 1 260px" }}>
                      <AlertCircle size={15} style={{ flexShrink: 0, marginTop: 2 }} /> <span>{opError}</span>
                    </div>
                    {claimLinkInstead && walletTab === "send" && (
                      <button
                        type="button"
                        className="btn-secondary"
                        style={{ fontSize: 12, padding: "6px 11px", whiteSpace: "nowrap" }}
                        onClick={() => {
                          setLinkAmount(sendAmount);
                          setLinkInvRef(sendInvRef);
                          selectWalletTab("links");
                        }}
                      >
                        Send via Claim Link instead →
                      </button>
                    )}
                  </div>
                )}
                {feeBlock && (
                  <div
                    role="alert"
                    style={{ marginBottom: 14, padding: 12, borderRadius: 4, border: "1.5px solid #c97a16", background: "rgba(201, 122, 22, 0.08)", fontSize: 13, lineHeight: 1.5 }}
                  >
                    <div>
                      <strong>{relayActionLabel(feeBlock.action)} paused. Nothing was sent.</strong> {describeRejectedFee(feeBlock.error.verdict, feeBlock.error.asset).sentence}
                    </div>
                    <div style={{ marginTop: 3, color: "var(--ink-secondary)" }}>
                      Gateway: <code style={{ wordBreak: "break-all" }}>{feeBlock.error.gatewayUrl}</code>
                    </div>
                    {feeRetryIssue && <div role="status">{feeRetryIssue}</div>}
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 9 }}>
                      <button
                        type="button"
                        className="btn-primary"
                        style={{ fontSize: 12.5, padding: "7px 12px" }}
                        disabled={Boolean(opBusy)}
                        onClick={() => {
                          setSubmissionMode("direct");
                          setFeeBlock(null);
                        }}
                      >
                        Use Direct Self-Pay instead
                      </button>
                      {canApproveFee(feeBlock.error.verdict) && (
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ fontSize: 12.5, padding: "7px 12px" }}
                          disabled={Boolean(opBusy) || Boolean(feeRetryIssue)}
                          onClick={approveBlockedFeeAndRetry}
                        >
                          Pay this fee anyway
                        </button>
                      )}
                    </div>
                  </div>
                )}
                {opSuccess && (
                  <div role="status" aria-live="polite" style={{ marginBottom: 14, padding: 12, borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 13 }}>
                    <div style={{ fontWeight: 600, color: "var(--vault)" }}>{opSuccess.title}</div>
                    {(opSuccess.signatures.length > 0 || opSuccess.namedByGateway) && <div>{networkStatement(cluster)}</div>}
                    {opSuccess.detail && <div style={{ color: "var(--ink-secondary)", marginTop: 3 }}>{opSuccess.detail}</div>}
                    <ReceiptTransactions cluster={cluster} signatures={opSuccess.signatures} namedByGateway={opSuccess.namedByGateway} directReturn={directReturn} />
                    {opSuccess.claimLinkUrl && (
                      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8, marginTop: 8, paddingTop: 8, borderTop: "1px solid var(--vault-rule)" }}>
                        <code style={{ flex: "1 1 220px", fontSize: 11.5, wordBreak: "break-all", padding: "5px 8px", borderRadius: 4, background: "var(--sheet)", border: "1px solid var(--rule)" }}>
                          {opSuccess.claimLinkUrl}
                        </code>
                        <WalletCopyButton label="Copy Claim Link" value={opSuccess.claimLinkUrl} sensitive className="btn-primary" style={{ fontSize: 12, padding: "6px 12px", whiteSpace: "nowrap" }} />
                      </div>
                    )}
                    {opSuccess.txViewKey && (
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 8, paddingTop: 8, borderTop: "1px solid var(--vault-rule)" }}>
                        <WalletCopyButton label="Copy TX View Key (audtx1…)" value={opSuccess.txViewKey} sensitive style={{ fontSize: 11.5, padding: "5px 9px" }} />
                        <WalletCopyButton label="Copy Auditor Link" value={buildAuditorVerifyUrl(opSuccess.txViewKey, cluster)} sensitive style={{ fontSize: 11.5, padding: "5px 9px" }} />
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ fontSize: 11.5, padding: "5px 9px" }}
                          disabled={Boolean(opBusy)}
                          onClick={() => switchMode("permissions", "share")}
                        >
                          <ShieldCheck size={12} /> Share &amp; Verify →
                        </button>
                      </div>
                    )}
                  </div>
                )}

                </div>
                <fieldset disabled={Boolean(opBusy) || !wallet} aria-label="Vault actions" style={{ padding: 0, margin: 0, minWidth: 0, border: 0 }}>
                {needsDirectPayer && ["send", "links", "exit"].includes(walletTab) && (
                  <div className="fee-quote-issue" role="status">
                    Direct Self-Pay needs a public wallet to cover Solana fees. Connecting won’t submit a payment.
                    <div>
                      <button type="button" className="wallet-text-action" onClick={() => void handleConnectWallet()}>
                        Connect Solana wallet for Direct Self-Pay
                      </button>
                      <button type="button" className="wallet-text-action" onClick={() => setSubmissionMode("gateway")}>
                        Use Audren Gateway
                      </button>
                    </div>
                  </div>
                )}
                {!routeReady && ["send", "links", "card", "exit"].includes(walletTab) && (
                  <div className="fee-quote-issue" role="status">
                    Choose a route to see the fee and continue.
                    <div>
                      {submissionMode === "custom" && (
                        <button type="button" className="wallet-text-action" onClick={() => {
                          const field = document.querySelector<HTMLInputElement>('[name="customGatewayUrl"]');
                          field?.scrollIntoView({ block: "center" });
                          field?.focus({ preventScroll: true });
                        }}>Edit gateway</button>
                      )}
                      <button type="button" className="wallet-text-action" onClick={() => setSubmissionMode("gateway")}>Use Audren Gateway</button>
                      <button type="button" className="wallet-text-action" onClick={() => setSubmissionMode("direct")}>Use Direct Self-Pay</button>
                    </div>
                  </div>
                )}
                {!(walletTab === "card" ? activeCardAsset : activeAsset) && (
                  <div id={`wallet-panel-${walletTab}`} role="tabpanel" aria-labelledby={`wallet-tab-${walletTab}`}>
                    <div role="status" className="wallet-asset-status">
                      {syncError ? (
                        <>
                          Assets unavailable.{" "}
                          <button type="button" onClick={() => document.getElementById("wallet-sync-error")?.focus()}>
                            Review the sync error
                          </button>
                        </>
                      ) : !syncing && assetsWithShielded.length ? (
                        <>
                          The selected token is unavailable. Choose another token above or{" "}
                          <button type="button" onClick={() => void syncAll()} disabled={Boolean(opBusy)}>
                            retry sync
                          </button>.
                        </>
                      ) : "Loading wallet assets…"}
                    </div>
                  </div>
                )}

                {/* TAB 1: DEPOSIT */}
                {walletTab === "deposit" && activeAsset && (
                  <div id="wallet-panel-deposit" role="tabpanel" aria-labelledby="wallet-tab-deposit" style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 560 }}>
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      {connectedPubkey && balancesPending ? (
                        <span role="status">Checking the balance of your connected wallet…</span>
                      ) : activeAsset.balanceUnavailable ? (
                        <>Couldn’t check your public balance. Retry sync before shielding.</>
                      ) : shieldAvailable === null ? (
                        <>Connect your wallet to see how much {tokenLabel(activeAsset)} you can shield.</>
                      ) : (
                        <>
                          <strong style={{ color: "var(--ink)" }}>
                            {formatTokenAmount(shieldAvailable, activeAsset.decimals, activeAsset.decimals)} {tokenLabel(activeAsset)}
                          </strong>{" "}available to shield.
                          {activeAsset.isNativeSol && " We keep 0.01 SOL for fees. Max also accounts for new storage on Solana."}
                          {splitAccount && ` Another ${formatBalance(activeAsset.publicBalance - activeAsset.canonicalPublicBalance, activeAsset.decimals)} ${tokenLabel(activeAsset)} is in a separate token account. Move it to your default token account to shield it.`}
                        </>
                      )}
                    </div>
                    {activeAsset.unsupportedReason && !activeAsset.detailsUnavailable && (
                      <div role="alert" style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", color: "var(--vermilion)", fontSize: 12.5 }}>
                        Cannot shield this mint: {activeAsset.unsupportedReason}
                      </div>
                    )}
                    {!activeAsset.isNativeSol && !activeAsset.unsupportedReason && activeAsset.registeredTokenVault === false && (
                      <ShieldSetupRent key={assetScope} rpc={rpc} hasTransferFee={Boolean(activeAsset.hasTransferFee)} publicSol={publicSol} />
                    )}
                    {!activeAsset.isNativeSol && !activeAsset.unsupportedReason && activeAsset.registeredTokenVault === undefined && (
                      <span className="direct-cost">Couldn’t check whether this token has a Vault. If this is the first deposit, your wallet also pays for two shared accounts. Check the SOL charge before approving.</span>
                    )}
                    <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <label htmlFor="depositAmount">Amount ({tokenLabel(activeAsset)})</label>
                        {connectedPubkey && !activeAsset.balanceUnavailable && activeAsset.canonicalPublicBalance > 0n && (
                          activeAsset.isNativeSol && activeAsset.canonicalPublicBalance <= SHIELD_SOL_RESERVE ? (
                            <span style={{ fontSize: 11.5, color: "var(--muted)" }}>Keep at least 0.01 SOL for transaction fees</span>
                          ) : (
                            <button
                              type="button"
                              disabled={Boolean(opBusy) || checkingShieldMax || !ledger || Boolean(syncError) || Boolean(activeAsset.unsupportedReason)}
                              onClick={() => void fillMaxDeposit()}
                              style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 12, color: "var(--vault)", textDecoration: "underline" }}
                            >
                              {checkingShieldMax ? "Checking max…" : activeAsset.isNativeSol ? "Max (keeps SOL for fees)" : "Max"}
                            </button>
                          )
                        )}
                      </div>
                      <input
                        id="depositAmount"
                        name="depositAmount"
                        {...fieldFeedback("depositAmount", depositInput.error ?? shieldCredit?.error ?? null)}
                        type="text"
                        inputMode="decimal"
                        value={depositAmount}
                        onChange={(e) => {
                          maxResolveSeqRef.current += 1;
                          setCheckingShieldMax(false);
                          setDepositAmount(e.target.value);
                        }}
                        placeholder={`e.g. ${activeAsset.isNativeSol ? "0.05" : "10"}`}
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                      />
                      <FieldError name="depositAmount" error={depositInput.error ?? shieldCredit?.error ?? null} />
                      <CardIssuerFee estimate={shieldCredit} decimals={activeAsset.decimals} symbol={tokenLabel(activeAsset)} destination="Vault" />
                      {shieldFeeUnknown && depositInput.amount > 0n && (
                        <span className="direct-cost" role="status">The issuer fee of this token is not known yet. It is checked before you sign, and you see the net amount first.</span>
                      )}
                    </div>
                    <div style={{ fontSize: 12, color: "var(--muted)" }}>
                      Your connected wallet pays for one transaction and any new storage. The amount, asset and wallet address are public on Solana, together with {activeAsset.isToken2022 ? "a one-time receiving key that does not name your Vault" : "your Vault’s receiving key"}. A later private spend hides which deposit it came from.
                    </div>
                    {depositInput.exceeds && Boolean(shieldAvailable) && ledger && !syncError && !activeAsset.unsupportedReason && (
                      <button type="button" className="wallet-text-action" disabled={checkingShieldMax} onClick={() => void fillMaxDeposit()}>Use max</button>
                    )}
                    <div>
                      <button
                        type="button"
                        className="btn-primary"
                        disabled={
                          connectedPubkey
                            ? Boolean(opBusy) ||
                              !ledger ||
                              Boolean(syncError) ||
                              Boolean(activeAsset.balanceUnavailable) ||
                              checkingShieldMax || !depositInput.amount || Boolean(shieldCredit?.error) ||
                              Boolean(activeAsset.unsupportedReason) ||
                              keysRefusal !== null
                            : Boolean(opBusy)
                        }
                        onClick={() => (connectedPubkey ? void handleLiveDeposit() : void handleConnectWallet())}
                        style={{ padding: "11px 18px", fontSize: 14 }}
                      >
                        <ArrowDownToLine size={14} /> {connectedPubkey ? `Shield ${tokenLabel(activeAsset)}` : "Connect wallet to Shield"}
                      </button>
                    </div>
                  </div>
                )}

                {/* TAB 2: PRIVATE SEND */}
                {walletTab === "send" && activeAsset && (
                  <div id="wallet-panel-send" role="tabpanel" aria-labelledby="wallet-tab-send" style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 620 }}>
                    {emptyVaultNotice}
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      {!emptyVaultNotice && (
                        <>Available to send <strong style={{ color: "var(--ink)" }}>{shieldedText(activeAsset)} {tokenLabel(activeAsset)}</strong>.{" "}</>
                      )}
                      No Audren address? Send a private payment with{" "}
                      <button type="button" onClick={() => selectWalletTab("links")} style={{ background: "none", border: "none", padding: 0, cursor: "pointer", color: "var(--vault)", textDecoration: "underline", fontSize: "inherit" }}>
                        Claim Links
                      </button>
                      .
                    </div>
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <span>Recipient address</span>
                      <input
                        name="sendRecipient"
                        {...fieldFeedback("sendRecipient", sendRecipientError)}
                        type="text"
                        value={sendRecipient}
                        onChange={(e) => {
                          maxResolveSeqRef.current += 1;
                          if (e.target.value.trim() !== sendAddress) setSendFeePreview(null);
                          setSendRecipient(e.target.value);
                        }}
                        placeholder="audpq1…, aud1… or Solana"
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                      />
                      <FieldError name="sendRecipient" error={sendRecipientError} />
                    </label>
                    <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                        <label htmlFor="sendAmount">Amount ({tokenLabel(activeAsset)})</label>
                        {vaultBalanceReady && activeAsset.shieldedBalance > 0n && (
                          <button
                            type="button"
                            disabled={!routeReady || checkingSpendMax}
                            onClick={() => {
                              void resolveAndSetMaxSpendable({
                                asset: activeAsset,
                                setPreview: setSendFeePreview,
                                setAmount: setSendAmount,
                                kemCount: countFirstContactMails(sendAddress),
                                nOut: NOTES_CREATED.payment,
                              });
                            }}
                            style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 12, color: "var(--vault)", textDecoration: "underline" }}
                          >
                            {checkingSpendMax ? "Checking max…" : "Max spendable"}
                          </button>
                        )}
                      </div>
                      <input
                        id="sendAmount"
                        name="sendAmount"
                        {...fieldFeedback("sendAmount", sendInput.error ?? sendDebit.error)}
                        type="text"
                        inputMode="decimal"
                        value={sendAmount}
                        onChange={(e) => {
                          maxResolveSeqRef.current += 1;
                          setSpendMax(null);
                          if (checkAmount(e.target.value, activeAsset.decimals).amount !== sendInput.amount) setSendFeePreview(null);
                          setSendAmount(e.target.value);
                        }}
                        placeholder="0.00"
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                      />
                      <FieldError name="sendAmount" error={sendInput.error ?? sendDebit.error} />
                    </div>
                    {!sendQuote.error && maxProblem}
                    <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
                      <span style={{ color: "var(--muted)" }}>
                        Invoice / order reference (optional, encrypted, {sendReference.bytes}/{sendReference.limit} UTF-8 bytes)
                      </span>
                      <input
                        name="sendInvRef"
                        {...fieldFeedback("sendInvRef", sendReference.error)}
                        type="text"
                        value={sendInvRef}
                        onChange={(e) => setSendInvRef(e.target.value)}
                        placeholder="e.g. INV-2026-42"
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                      />
                      <FieldError name="sendInvRef" error={sendReference.error} />
                    </label>
                    <div style={{ padding: "10px 12px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, lineHeight: 1.55, color: "var(--ink-secondary)" }}>
                      {submissionMode === "direct" ? (
                        <div>
                          <strong>Direct Self-Pay</strong>
                          <DirectAdvance notes={directInputs} publicSol={publicSol} />
                          The source note, recipient and payment amount stay private.
                        </div>
                      ) : activeSendFeePreview ? (
                        <div>
                          <strong>Gateway fee:</strong>{" "}
                          <span style={{ fontFamily: "var(--font-mono)" }}>
                            {formatBalance(activeSendFeePreview.feeLam, activeAsset.decimals)} {tokenLabel(activeAsset)}
                          </span>{" "}
                          <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                          {sendDebit.total && <strong> · Vault total {sendDebit.total} </strong>}
                          {feeBasisLabel({ selectedNotes: activeSendFeePreview.selectedNotes, kemCount: activeSendFeePreview.kemCount, channel: true })}
                          {" · "}Temporary SOL required: <code>0</code> · Hidden: source note, recipient, and payment amount (fee token &amp; fee leg public if fee &gt; 0).
                          <GatewayFeeWarning payment={{ amount: sendInput.amount, fee: activeSendFeePreview.feeLam }} verdict={previewVerdict(activeSendFeePreview, activeAsset, sendAmount)} asset={feeAssetOf(activeAsset)} />
                        </div>
                      ) : sendQuote.requested ? quoteStatus(sendQuote) : !routeReady ? null : (
                        <div>
                          <strong>Route:</strong> {activeGatewayHost ?? "Gateway"}{" "}
                          <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} /> · Hidden: source note, recipient, and payment amount.
                        </div>
                      )}
                    </div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                      <button
                        type="button"
                        className="btn-primary"
                        disabled={Boolean(opBusy) || !ledger || Boolean(syncError) || !sendAddress || Boolean(sendRecipientError || sendReference.error) || !sendInput.amount || checkingSpendMax || !canSubmit(activeSendFeePreview) || Boolean(sendDebit.error) || activeAsset.shieldedBalance <= 0n}
                        onClick={() => void handlePrivateSend()}
                        style={{ padding: "10px 16px", fontSize: 13.5 }}
                      >
                        <Send size={14} /> Send privately
                      </button>
                      <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                    </div>

                    <details open={manageBalance} onToggle={(event) => setManageBalance(event.currentTarget.open)} style={{ marginTop: 4, paddingTop: 10, borderTop: "1px solid var(--rule)" }}>
                      <summary style={{ cursor: "pointer", fontSize: 12.5, fontWeight: 500, color: "var(--ink-secondary)" }}>
                        Manage balance — combine your own shielded notes ({activeAssetNotes.length} {tokenLabel(activeAsset)} note{activeAssetNotes.length === 1 ? "" : "s"})
                      </summary>
                        {combining}
                      </details>
                  </div>
                )}

                {/* TAB 3: CLAIM LINKS (First-Class Primitive: Create / Redeem / Saved) */}
                {walletTab === "links" && activeAsset && (
                  <div id="wallet-panel-links" role="tabpanel" aria-labelledby="wallet-tab-links" style={{ display: "flex", flexDirection: "column", gap: 18, maxWidth: 680 }}>
                    {emptyVaultNotice}
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      Share private cash links (<code>audb1…</code>) for any compatible SOL, SPL, or Token-2022 asset—even if the recipient does not have an Audren address yet.
                    </div>

                    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 280px), 1fr))", gap: 14 }}>
                      {/* Create Claim Link */}
                      <div style={{ padding: 16, border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10 }}>
                        <strong style={{ fontSize: 14 }}>Create a Claim Link</strong>
                        <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
                          Available shielded {tokenLabel(activeAsset)}:{" "}
                          <strong style={{ color: "var(--ink)" }}>{shieldedText(activeAsset)} {tokenLabel(activeAsset)}</strong>
                        </span>
                        <div style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12.5 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                            <label htmlFor="linkAmount">Amount ({tokenLabel(activeAsset)})</label>
                            {vaultBalanceReady && activeAsset.shieldedBalance > 0n && (
                              <button
                                type="button"
                                disabled={!routeReady || checkingSpendMax}
                                onClick={() => {
                                  void resolveAndSetMaxSpendable({
                                    asset: activeAsset,
                                    setPreview: setLinkCreateFeePreview,
                                    setAmount: setLinkAmount,
                                    kemCount: 0,
                                    nOut: NOTES_CREATED.payment,
                                  });
                                }}
                                style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 11.5, color: "var(--vault)", textDecoration: "underline" }}
                              >
                                {checkingSpendMax ? "Checking max…" : "Max"}
                              </button>
                            )}
                          </div>
                          <input
                            id="linkAmount"
                            name="linkAmount"
                            {...fieldFeedback("linkAmount", linkInput.error ?? linkDebit.error)}
                            type="text"
                            inputMode="decimal"
                            value={linkAmount}
                            onChange={(e) => {
                              maxResolveSeqRef.current += 1;
                              setSpendMax(null);
                              if (checkAmount(e.target.value, activeAsset.decimals).amount !== linkInput.amount) setLinkCreateFeePreview(null);
                              setLinkAmount(e.target.value);
                            }}
                            placeholder="0.00"
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                          />
                          <FieldError name="linkAmount" error={linkInput.error ?? linkDebit.error} />
                        </div>
                        {!linkQuote.error && maxProblem}
                        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                          <span style={{ color: "var(--muted)" }}>
                            Memo / reference (optional, encrypted, {linkReference.bytes}/{linkReference.limit} UTF-8 bytes)
                          </span>
                          <input
                            name="linkInvRef"
                            {...fieldFeedback("linkInvRef", linkReference.error)}
                            type="text"
                            value={linkInvRef}
                            onChange={(e) => setLinkInvRef(e.target.value)}
                            placeholder="e.g. GIFT-01"
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                          />
                          <FieldError name="linkInvRef" error={linkReference.error} />
                        </label>
                        <div style={{ fontSize: 11.5, color: "var(--muted)", lineHeight: 1.45 }}>
                          {submissionMode === "direct" && <DirectAdvance notes={directInputs} publicSol={publicSol} />}
                          {!activeLinkCreateFeePreview && quoteStatus(linkQuote)}
                          {activeLinkCreateFeePreview ? (
                            <>
                              Creation fee:{" "}
                              <strong style={{ fontFamily: "var(--font-mono)", color: "var(--ink)" }}>
                                {formatBalance(activeLinkCreateFeePreview.feeLam, activeAsset.decimals)} {tokenLabel(activeAsset)}
                              </strong>{" "}
                              <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                              {linkDebit.total && <strong> · Vault total {linkDebit.total}</strong>}. Treat links like cash: anyone with the URL can claim the funds. Outbound links are recoverable from your recovery seed, saved encrypted in this browser, and included in encrypted backups.
                              <GatewayFeeWarning payment={{ amount: linkInput.amount, fee: activeLinkCreateFeePreview.feeLam }} verdict={previewVerdict(activeLinkCreateFeePreview, activeAsset, linkAmount)} asset={feeAssetOf(activeAsset)} />
                            </>
                          ) : (
                            <>
                              Treat links like cash: anyone with the URL can claim the funds. Outbound links are recoverable from your recovery seed, saved durably before broadcast, and included in encrypted backups.
                            </>
                          )}
                        </div>
                        <button
                          type="button"
                          className="btn-primary"
                          disabled={Boolean(opBusy) || !ledger || Boolean(syncError) || !linkInput.amount || checkingSpendMax || !canSubmit(activeLinkCreateFeePreview) || Boolean(linkDebit.error) || Boolean(linkReference.error) || activeAsset.shieldedBalance <= 0n}
                          onClick={() => void handlePrivateSend({ bearerMode: true })}
                          style={{ padding: "9px 14px", fontSize: 13 }}
                        >
                          <Link2 size={14} /> Create claim link
                        </button>
                        <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                      </div>

                      {/* Redeem Claim Link */}
                      <div style={{ padding: 16, border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10 }}>
                        <strong style={{ fontSize: 14 }}>Redeem a Claim Link</strong>
                        <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
                          Paste an <code>audb1…</code> link or shareable URL to inspect balance &amp; net receipt before claiming into your Vault.
                        </span>
                        <input
                          name="claimLinkInput"
                          {...fieldFeedback("claimLinkInput", claimFieldError)}
                          autoComplete="off"
                          spellCheck={false}
                          aria-label="Paste audb1 claim link or URL"
                          type="text"
                          value={claimLinkInput}
                          onChange={(e) => setClaimLinkInput(e.target.value)}
                          placeholder="audb1… or Claim Link"
                          style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                        />
                        <FieldError name="claimLinkInput" error={claimFieldError} />
                        {validClaim && (
                          <div role="status" style={{ padding: "9px 11px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--sheet)", fontSize: 12, lineHeight: 1.5 }}>
                            {claimInspection ? (
                              (() => {
                                const first = claimInspection.unspentNotes[0];
                                const match = noteAssets.get(first.assetId);
                                const fee =
                                  activeClaimFeePreview && match && activeClaimFeePreview.mint === quoteMintForAsset(match)
                                    ? activeClaimFeePreview.feeLam
                                    : 0n;
                                const net = first.amount > fee ? first.amount - fee : 0n;
                                return (
                                  <>
                                    <div style={{ fontWeight: 600, color: "var(--vault)" }}>
                                      Claimable on {cluster === "devnet" ? "Devnet" : "Mainnet"} ({claimInspection.unspentNotes.length} unspent note{claimInspection.unspentNotes.length === 1 ? "" : "s"})
                                    </div>
                                    <div style={{ fontFamily: "var(--font-mono)", marginTop: 3 }}>
                                      Gross: {match ? `${formatBalance(first.amount, match.decimals)} ${tokenLabel(match)}` : `${first.amount.toString()} base units`}
                                      {submissionMode === "direct" ? (
                                        <> · Direct Self-Pay (0 token fee)<DirectAdvance notes={1} publicSol={publicSol} /></>
                                      ) : activeClaimFeePreview && match && activeClaimFeePreview.mint === quoteMintForAsset(match) ? (
                                        <>
                                          {" · "}Gateway fee:{" "}
                                          {fee === 0n ? `0 ${tokenLabel(match)} (sponsored)` : `${formatBalance(fee, match.decimals)} ${tokenLabel(match)}`}{" "}
                                          <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                                          {" · "}Est. net: <strong>{formatBalance(net, match.decimals)} {tokenLabel(match)}</strong>
                                          {claimConsumed && feeIssue({
                                            error: "The gateway fee would use the entire claim. Choose another route.",
                                            retry: () => setClaimQuoteAttempt((n) => n + 1),
                                          })}
                                          <GatewayFeeWarning verdict={previewVerdict(activeClaimFeePreview, match, "", net > 0n ? net : undefined)} asset={feeAssetOf(match)} />
                                        </>
                                      ) : !routeReady ? " · Choose a submission route." : claimFeePreviewStatus === "missing_mint" ? (
                                        " · Add this token’s mint above to get a fee quote, or select Direct Self-Pay."
                                      ) : claimFeePreviewStatus === "error" ? (
                                        feeIssue({ error: claimFeePreviewError, retry: () => setClaimQuoteAttempt((n) => n + 1) })
                                      ) : (
                                        " · Loading Gateway fee quote…"
                                      )}
                                    </div>
                                    {claimInspection.unspentNotes.length > 1 && (
                                      <div style={{ color: "var(--muted)", marginTop: 3 }}>
                                        All {claimInspection.unspentNotes.length} notes on this link can be claimed sequentially.
                                      </div>
                                    )}
                                  </>
                                );
                              })()
                            ) : (
                              <span style={{ color: "var(--muted)" }}>{claimLinkText(claimLook, claimLinkInput, networkName)}</span>
                            )}
                          </div>
                        )}
                        <button
                          type="button"
                          className="btn-primary"
                          disabled={
                            Boolean(opBusy) ||
                            !ledger ||
                            Boolean(syncError) ||
                            !claimInspection ||
                            !canSubmit(activeClaimFeePreview) || claimConsumed ||
                            keysRefusal !== null
                          }
                          onClick={() => void handleClaimBearerLink()}
                          style={{ padding: "9px 14px", fontSize: 13, marginTop: "auto" }}
                        >
                          Claim into my Vault
                        </button>
                        <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                      </div>
                    </div>

                    {/* Saved Links */}
                    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <strong style={{ fontSize: 13.5 }}>
                          Saved Claim Links ({clusterSavedBearerLinks.length} on {cluster === "devnet" ? "Devnet" : "Mainnet"})
                        </strong>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {wallet && /^[0-9a-f]{64}$/i.test(seedHex) && (
                            <button
                              type="button"
                              className="btn-secondary"
                              disabled={Boolean(opBusy)}
                              style={{ fontSize: 11.5, padding: "4px 9px" }}
                              onClick={() => {
                                void (async () => {
                                  try {
                                    setOpBusy("Syncing Solana state & scanning recovery seed for unclaimed Claim Links…");
                                    setOpError(null);
                                    const liveLedger = await syncLedger();
                                    publishVaultRead(liveLedger, readVaultNotes(wallet, liveLedger));
                                    const masterBytes = hexToBytes(seedHex);
                                    const { links: discoveredLinks } = scanSenderBearerLinks(masterBytes, liveLedger, {
                                      cluster,
                                      programId: AUDREN.programId,
                                    });
                                    const origin = typeof window !== "undefined" ? window.location.origin : "https://audren.xyz";
                                    const clusterQs = cluster === "devnet" ? "?cluster=devnet&tab=links" : "?tab=links";
                                    const walletOwnerPkHex = bytesToHex(digestToBytes(wallet.ownerPk));
                                    let addedUnclaimed = 0;
                                    const scannedRecs: SavedBearerLinkRecord[] = discoveredLinks.map((item) => {
                                      const fullUrl = `${origin}/demo/${clusterQs}#claim=${item.link}`;
                                      const sum = summarizeBearerLinkAmount(item, discoveredAssets);
                                      if (item.status === "claimable") addedUnclaimed++;
                                      return {
                                        link: fullUrl,
                                        amountLabel: sum.amountLabel,
                                        symbol: sum.symbol,
                                        cluster,
                                        createdAtMs: currentTimestampMs(),
                                        status: item.status === "claimable" ? "outstanding" : "claimed",
                                        linkIndex: Number(item.linkIndex),
                                        walletOwnerPkHex,
                                      };
                                    });
                                    const merged = await mutateBearerLinksLocked(
                                      walletRecords(),
                                      (existing) => {
                                        const out = [...existing];
                                        for (const recItem of scannedRecs) {
                                          const idx = out.findIndex((r) => r.link === recItem.link);
                                          if (idx >= 0) {
                                            out[idx] = {
                                              ...out[idx],
                                              ...recItem,
                                              createdAtMs: out[idx].createdAtMs || recItem.createdAtMs,
                                            };
                                          } else {
                                            out.unshift(recItem);
                                          }
                                        }
                                        return out;
                                      },
                                      { strict: false, fallbackLinks: savedBearerLinks },
                                    );
                                    showBearerLinks(merged.links);
                                    const notes: string[] = [];
                                    if (scannedRecs.length > 0 && !(merged.persisted && getVaultStorage())) {
                                      notes.push("This browser could not store them, so they are shown only until you close this page.");
                                    }
                                    setOpSuccess({
                                      title: discoveredLinks.length > 0 ? "Seed Claim Link scan complete" : "No outbound Claim Links found",
                                      signatures: [],
                                      detail:
                                        (discoveredLinks.length > 0
                                          ? `Recovered ${discoveredLinks.length} outbound Claim Link${discoveredLinks.length === 1 ? "" : "s"} (${addedUnclaimed} still unclaimed and ready to copy or reclaim).`
                                          : "No outbound seed-derived Claim Links were found on-chain for this recovery seed.") +
                                        (notes.length > 0 ? ` ${notes.join(" ")}` : ""),
                                    });
                                  } catch (e) {
                                    reportOperationError(e);
                                  } finally {
                                    setOpBusy(null);
                                  }
                                })();
                              }}
                            >
                              Scan seed for unclaimed links
                            </button>
                          )}
                          {clusterArchivedBearerLinks.length > 0 && (
                            <button
                              type="button"
                              className="btn-secondary"
                              style={{ fontSize: 11.5, padding: "4px 9px" }}
                              onClick={() => setShowArchivedLinks((v) => !v)}
                            >
                              {showArchivedLinks
                                ? "Hide archived"
                                : `Show archived (${clusterArchivedBearerLinks.length})`}
                            </button>
                          )}
                        </div>
                      </div>
                      {clusterSavedBearerLinks.length === 0 ? (
                        <div style={{ fontSize: 12.5, color: "var(--muted)", padding: "10px 12px", borderRadius: 4, border: "1px dashed var(--rule)" }}>
                          No saved Claim Links on {cluster === "devnet" ? "Devnet" : "Mainnet"} yet. Links you create appear here with live status until you archive them.
                        </div>
                      ) : (
                        clusterSavedBearerLinks.map((item) => {
                          const live = ledger ? (() => { try { return readClaimLink(item.link, ledger).state; } catch { return null; } })() : null;
                          const displayStatus =
                            live === "claimable" ? "Outstanding"
                              : live === "claimed" || item.status === "claimed" ? "Claimed"
                              : item.status === "pending" ? "Waiting for its payment"
                              : item.status === "unknown" ? "Payment not confirmed"
                              : live ? "Not seen on Solana yet"
                              : "Not checked yet";
                          const isStillClaimable = live === "claimable";
                          const isFunded = isStillClaimable || live === "claimed" || claimLinkIsFunded(item);
                          const needsArchiveConfirm = live !== "claimed" && item.status !== "claimed";
                          return (
                            <div key={item.link} style={{ padding: 12, borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 12.5 }}>
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                                <strong style={{ color: "var(--vault)" }}>
                                  {item.symbol ? `${item.amountLabel} ${item.symbol}` : item.amountLabel} · {new Date(item.createdAtMs).toLocaleDateString()}
                                </strong>
                                <span style={{ fontFamily: "var(--font-mono)", fontSize: 11, padding: "2px 7px", borderRadius: 3, border: "1px solid var(--rule)", background: "var(--paper)" }}>
                                  {displayStatus}
                                </span>
                              </div>
                              {isFunded ? (
                                <code style={{ display: "block", wordBreak: "break-all", marginTop: 4, fontSize: 11.5 }}>{item.link}</code>
                              ) : (
                                <div style={{ marginTop: 4, color: "var(--muted)" }}>{hiddenClaimLinkText(item)}</div>
                              )}
                              <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 8 }}>
                                {isFunded && (
                                  <WalletCopyButton label="Copy link" value={item.link} sensitive style={{ fontSize: 12, padding: "6px 10px" }} />
                                )}
                                {isStillClaimable && (
                                  <button
                                    type="button"
                                    className="btn-secondary"
                                    style={{ fontSize: 12, padding: "6px 10px" }}
                                    onClick={() => {
                                      setClaimLinkInput(item.link);
                                      const input = document.querySelector<HTMLInputElement>('input[aria-label="Paste audb1 claim link or URL"]');
                                      if (input) {
                                        input.scrollIntoView({ behavior: "smooth", block: "center" });
                                        input.focus();
                                      }
                                    }}
                                  >
                                    Load into Claim form
                                  </button>
                                )}
                                {confirmRemoveLink === item.link ? (
                                  <>
                                    <button
                                      type="button"
                                      className="btn-primary"
                                      style={{ fontSize: 12, padding: "6px 10px" }}
                                      onClick={() => {
                                        void mutateBearerLinksLocked(
                                          walletRecords(),
                                          (fresh) =>
                                            fresh.map((x) => (x.link === item.link ? { ...x, archived: true } : x)),
                                          { strict: false, fallbackLinks: savedBearerLinks },
                                        ).then((res) => {
                                          showBearerLinks(res.links);
                                          setConfirmRemoveLink(null);
                                        });
                                      }}
                                    >
                                      {isStillClaimable ? "Archive unredeemed link anyway" : "Confirm archive"}
                                    </button>
                                    <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "6px 10px" }} onClick={() => setConfirmRemoveLink(null)}>
                                      Cancel
                                    </button>
                                  </>
                                ) : (
                                  <button
                                    type="button"
                                    className="btn-secondary"
                                    style={{ fontSize: 12, padding: "6px 10px" }}
                                    onClick={() => {
                                      if (needsArchiveConfirm) {
                                        setConfirmRemoveLink(item.link);
                                      } else {
                                        void mutateBearerLinksLocked(
                                          walletRecords(),
                                          (fresh) =>
                                            fresh.map((x) => (x.link === item.link ? { ...x, archived: true } : x)),
                                          { strict: false, fallbackLinks: savedBearerLinks },
                                        ).then((res) => showBearerLinks(res.links));
                                      }
                                    }}
                                  >
                                    Archive
                                  </button>
                                )}
                              </div>
                            </div>
                          );
                        })
                      )}
                      {showArchivedLinks && clusterArchivedBearerLinks.length > 0 && (
                        <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 4 }}>
                          <span style={{ fontSize: 12, color: "var(--muted)", fontWeight: 500 }}>Archived Claim Links (local recovery view)</span>
                          {clusterArchivedBearerLinks.map((item) => (
                            <div key={item.link} style={{ padding: 10, borderRadius: 4, border: "1px dashed var(--rule)", background: "var(--paper)", fontSize: 12 }}>
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                                <strong>{item.symbol ? `${item.amountLabel} ${item.symbol}` : item.amountLabel} · {new Date(item.createdAtMs).toLocaleDateString()}</strong>
                                <div style={{ display: "flex", gap: 6 }}>
                                  {claimLinkIsFunded(item) && (
                                    <WalletCopyButton label="Copy link" value={item.link} sensitive style={{ fontSize: 11.5, padding: "4px 8px" }} />
                                  )}
                                  <button
                                    type="button"
                                    className="btn-secondary"
                                    style={{ fontSize: 11.5, padding: "4px 8px" }}
                                    onClick={() => {
                                      void mutateBearerLinksLocked(
                                        walletRecords(),
                                        (fresh) =>
                                          fresh.map((x) => (x.link === item.link ? { ...x, archived: false } : x)),
                                        { strict: false, fallbackLinks: savedBearerLinks },
                                      ).then((res) => showBearerLinks(res.links));
                                    }}
                                  >
                                    Restore
                                  </button>
                                </div>
                              </div>
                              {claimLinkIsFunded(item) ? (
                                <code style={{ display: "block", wordBreak: "break-all", marginTop: 4, fontSize: 11, color: "var(--muted)" }}>{item.link}</code>
                              ) : (
                                <div style={{ marginTop: 4, color: "var(--muted)" }}>{hiddenClaimLinkText(item)}</div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* TAB 4: SPENDING CARD */}
                {walletTab === "card" && activeCardAsset && (
                  <div id="wallet-panel-card" role="tabpanel" aria-labelledby="wallet-tab-card" style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 680 }}>
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      Load a disposable <strong style={{ color: "var(--ink)" }}>Spending Card</strong> from your private Vault (supports SOL,
                      SPL, and compatible Token-2022). Each checkout tap is one Solana transaction with zero pool ledger growth (a
                      token tap without a gateway adds one that funds a temporary signer and one that returns the rest), and unused
                      funds reclaim back to your wallet from your recovery seed.
                    </div>

                    {discoveredActiveCards.length > 0 && (
                      <div
                        style={{
                          padding: "11px 14px",
                          borderRadius: 4,
                          border: "1px solid var(--vault-rule)",
                          background: "var(--vault-tint)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 8,
                        }}
                      >
                        <div style={{ fontSize: 12, fontWeight: 600, color: "var(--ink)" }}>
                          Your Cards ({discoveredActiveCards.length})
                        </div>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                          {discoveredActiveCards.map((c) => {
                            const matchedAsset = assetsWithShielded.find((a) =>
                              c.isNativeSol ? a.isNativeSol : !a.isNativeSol && a.mint === c.mint,
                            );
                            const sym = c.isNativeSol ? "SOL" : matchedAsset ? tokenLabel(matchedAsset) : shortMintLabel(c.mint);
                            const dec = matchedAsset?.decimals ?? c.decimals;
                            // Keep this lookup opt-in and separate from the active Card's status.
                            if (!matchedAsset && !c.isNativeSol) {
                              return (
                                <div key={c.address} style={{ display: "grid", gap: 6, minWidth: 0, fontSize: 12.5 }}>
                                  <strong>{cardName(c.cardNumber)} · {c.balance === undefined ? "Balance could not be read" : `${formatBalance(c.balance, dec)} ${sym}`}</strong>
                                  <CopyableId value={c.mint} display={sym} prefix="Token mint" copyLabel="Copy token mint" />
                                  <span>To manage this Card, check the mint on Solana and add it to Your assets.</span>
                                  <MintField name={`cardMint-${c.address}`} knownMint={c.mint} disabled={Boolean(opBusy)}
                                    add={handleAddCustomMint} />
                                </div>
                              );
                            }
                            const targetKey = matchedAsset?.assetKey ?? NATIVE_SOL_ASSET_KEY;
                            const isSelected = cardLiveInfo?.address === c.address;
                            return (
                              <button
                                key={c.address}
                                type="button"
                                className={isSelected ? "btn-primary" : "btn-secondary"}
                                style={{
                                  padding: "6px 10px",
                                  fontSize: 12,
                                  fontFamily: "var(--font-mono)",
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: 6,
                                }}
                                onClick={() => {
                                  if (isSelected) {
                                    void refreshCardInfo();
                                    return;
                                  }
                                  showCard(c, targetKey);
                                }}
                              >
                                <span>{cardName(c.cardNumber)}</span>
                                <span>·</span>
                                <span>
                                  {c.balance === undefined ? `${sym} balance could not be read` : `${formatBalance(c.balance, dec)} ${sym}`}
                                </span>
                                <span style={{ opacity: 0.78 }}>
                                  {evaluateCardTapEligibility({ storage: walletStore(), cardAddress: c.address, chainNextTap: c.nextTap }).exclusive
                                    ? `(${c.remainingTaps.toLocaleString("en-US")} taps)`
                                    : "(Reclaim-only)"}
                                </span>
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {closedCardSol.map((found) => (
                      <div key={found.card.address} role="status"
                        style={{ padding: "11px 14px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", display: "grid", gap: 8, fontSize: 12.5, lineHeight: 1.55 }}>
                        <span>
                          <strong>{formatBalance(found.lamports, 9)} SOL</strong> reached {cardName(found.card.cardNumber)} after it was closed. A
                          closed Card cannot pay, but you can return the SOL to {shortMintLabel(String(found.card.terms.reclaimDest))}, the
                          Solana account this Card pays back to.
                        </span>
                        <button type="button" className="btn-secondary" style={{ justifySelf: "start", fontSize: 12, padding: "6px 10px" }}
                          disabled={Boolean(opBusy)} onClick={() => void handleReturnClosedCardSol(found)}>
                          Return {formatBalance(found.lamports, 9)} SOL
                        </button>
                      </div>
                    ))}

                    {cardDiscoveryWarnings.length > 0 && (
                      <div
                        role="status"
                        style={{
                          padding: "9px 12px",
                          borderRadius: 4,
                          border: "1px solid var(--rule)",
                          background: "var(--paper)",
                          fontSize: 12,
                          color: "var(--muted)",
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: 8,
                          flexWrap: "wrap",
                        }}
                      >
                        <span>{cardDiscoveryWarnings[0]}</span>
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ fontSize: 11.5, padding: "4px 9px" }}
                          onClick={() => void syncAll({ force: true })}
                        >
                          Look again
                        </button>
                      </div>
                    )}

                    <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
                      <select
                        name="cardAsset"
                        aria-label="Spending Card asset"
                        disabled={Boolean(opBusy)}
                        value={activeCardAsset.assetKey}
                        onChange={(e) => showCard(null, e.target.value)}
                        style={{ ...INPUT_STYLE, width: "auto", minWidth: 200, maxWidth: "100%", fontFamily: "var(--font-mono)", fontSize: 12.5 }}
                      >
                        {ownedDropdownAssets.length > 0 && (
                          <optgroup label="Your Wallet & Shielded Vault">
                            {ownedDropdownAssets.map((a) => (
                              <option key={a.assetKey} value={a.assetKey}>
                                {tokenLabel(a)} {a.isToken2022 ? "(T22)" : a.isNativeSol ? "(Native)" : "(SPL)"}
                                {a.shieldedBalance > 0n
                                  ? ` · Vault ${shieldedText(a, 4)}`
                                  : ` · Public ${!connectedPubkey ? "—" : balancesPending ? "Checking…" : a.balanceUnavailable ? "Unavailable" : formatBalance(a.publicBalance, a.decimals, 4)}`}
                              </option>
                            ))}
                          </optgroup>
                        )}
                        {otherDropdownAssets.length > 0 && (
                          <optgroup label={ownedDropdownAssets.length > 0 ? "Other Assets" : "Cluster Assets"}>
                            {otherDropdownAssets.map((a) => (
                              <option key={a.assetKey} value={a.assetKey}>
                                {tokenLabel(a)} {a.isToken2022 ? "(Token-2022)" : a.isNativeSol ? "(Native)" : "(SPL)"}
                              </option>
                            ))}
                          </optgroup>
                        )}
                      </select>
                      <strong style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--ink)" }}>{cardTitle}</strong>
                      <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--muted)" }}>
                        {!connectedPubkey
                          ? "Card status unknown"
                          : cardLookupError
                            ? "Card status unavailable"
                          : !cardLiveInfo
                            ? "Checking Card status…"
                            : cardLiveInfo?.status === "active"
                              ? cardAccess.localReady && cardLiveInfo.tapEligibility.exclusive
                                ? `Active · ${formatBalance(cardLiveInfo.balance, activeCardAsset.decimals)} ${tokenLabel(activeCardAsset)} · ${cardLiveInfo.tapEligibility.remainingTaps.toLocaleString("en-US")} / 1,024 taps left`
                                : `Active · ${formatBalance(cardLiveInfo.balance, activeCardAsset.decimals)} ${tokenLabel(activeCardAsset)} · Reclaim-only`
                              : cardLiveInfo?.status === "closed"
                                ? "Closed for good"
                                : "Not created yet"}
                      </span>
                      {existingCard && (
                        <button type="button" className="btn-secondary" style={{ padding: "5px 9px", fontSize: 12 }} disabled={Boolean(opBusy)} onClick={() => showCard("new")}>
                          New Card
                        </button>
                      )}
                    </div>

                    {shownIdentity && cardLiveInfo?.exists && (
                      <div
                        style={{
                          padding: "8px 11px",
                          borderRadius: 4,
                          border: "1px solid var(--rule)",
                          background: "var(--paper)",
                          fontSize: 12,
                          color: "var(--muted)",
                          display: "flex",
                          flexWrap: "wrap",
                          gap: 8,
                          alignItems: "center",
                          justifyContent: "space-between",
                        }}
                      >
                        <span>
                          Card address{" "}
                          <CopyableId
                            value={cardLiveInfo.address}
                            display={shortMintLabel(cardLiveInfo.address)}
                            href={solscanAccountUrl(cardLiveInfo.address, cluster) ?? undefined}
                            copyLabel="Copy Spending Card address"
                          />{" "}
                          · Unused funds return to{" "}
                          <CopyableId
                            value={cardLiveInfo.reclaimDest}
                            display={shortMintLabel(cardLiveInfo.reclaimDest)}
                            href={solscanAccountUrl(cardLiveInfo.reclaimDest, cluster) ?? undefined}
                            copyLabel="Copy Card reclaim destination"
                          />
                          {shownIdentity.terms.inactivitySlots > 0n &&
                            ` · After about ${Math.round(slotsToMinutes(shownIdentity.terms.inactivitySlots) / 60)} hours without a payment anyone may close it, and the funds go there`}
                        </span>
                      </div>
                    )}

                    {cardAccess.needsRefresh ? (
                      <div className="empty-vault-notice" role="status">
                        <span>Refresh token details to check current Card settings and issuer fees.</span>
                        <button type="button" className="btn-secondary" disabled={syncing || Boolean(opBusy)} onClick={() => void syncAll({ force: true })}>
                          {syncing ? "Refreshing…" : "Refresh token details"}
                        </button>
                      </div>
                    ) : activeCardAsset.unsupportedReason && (
                      <div role="alert" style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", color: "var(--vermilion)", fontSize: 12.5 }}>
                        Cannot use this mint on a Spending Card: {activeCardAsset.unsupportedReason}
                      </div>
                    )}

                    {!connectedPubkey ? (
                      <button type="button" className="btn-primary" disabled={Boolean(opBusy)} onClick={() => void handleConnectWallet()}
                        style={{ padding: "10px 16px", fontSize: 13.5 }}>
                        <CreditCard size={14} /> Connect wallet to check Cards
                      </button>
                    ) : cardLookupError ? (
                      <div role="alert" style={{ padding: "10px 13px", borderRadius: 4, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", color: "var(--vermilion)", fontSize: 12.5, display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <span>Could not read the status of this Card: {cardLookupError}</span>
                        <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "6px 10px" }} onClick={() => void refreshCardInfo()}>
                          Retry
                        </button>
                      </div>
                    ) : cardLiveInfo?.status === "closed" ? (
                      <div style={{ padding: "12px 14px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 13, display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                        <span>
                          <strong>{cardTitle} is closed for good.</strong> Open a new Card to load {tokenLabel(activeCardAsset)} and pay again.
                        </span>
                        <button type="button" className="btn-primary" style={{ padding: "8px 14px", fontSize: 13 }} disabled={Boolean(opBusy)} onClick={() => showCard("new")}>
                          New Card
                        </button>
                      </div>
                    ) : !cardLiveInfo ? null : !cardLiveInfo.exists ? (
                      <div>
                        {!cardAccess.localReady && (
                          <p role="status" className="wallet-field-error">To open and pay from a Card, use a browser with persistent storage and Web Locks.</p>
                        )}
                        <p style={{ fontSize: 13, margin: "0 0 10px", lineHeight: 1.5 }}>
                          Your public wallet pays {cardLiveInfo.rent === null ? "Card rent" : `${formatBalance(cardLiveInfo.rent, 9)} SOL in Card rent`}
                          {activeCardAsset.isNativeSol ? "" : ", plus rent for any new token accounts"} and transaction fees.
                          {cardLiveInfo.retainedRent !== null && ` Closing permanently reserves ${formatBalance(cardLiveInfo.retainedRent, 9)} SOL of that rent.`} The Card starts empty.
                        </p>
                        <button
                          type="button"
                          className="btn-primary"
                          disabled={Boolean(opBusy) || !cardAccess.canOpen}
                          onClick={() => void handleInitSpendingCard()}
                          style={{ padding: "10px 16px", fontSize: 13.5 }}
                        >
                          <CreditCard size={14} /> Create {tokenLabel(activeCardAsset)} Card
                        </button>
                      </div>
                    ) : !cardAccess.localReady || !cardLiveInfo.tapEligibility.exclusive ? (
                      <div role="status" className="empty-vault-notice">
                        {!cardAccess.localReady
                          ? "This browser can only reclaim funds. Paying requires persistent storage and Web Locks."
                          : cardLiveInfo.tapEligibility.status === "exhausted"
                            ? "All 1,024 payments on this Card have been used. Reclaim the balance to continue with a new Card."
                            : "This Card is reclaim-only here. You can return the balance to its destination and open a new Card for payments."}
                      </div>
                    ) : (
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 230px), 1fr))", gap: 14 }}>
                        <div style={{ padding: 16, border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                            <strong style={{ fontSize: 13.5 }}>Load Card privately from Vault</strong>
                            {vaultBalanceReady && activeCardAsset.shieldedBalance > 0n && (
                              <button
                                type="button"
                                disabled={!cardAccess.canSpend || !routeReady || checkingSpendMax}
                                onClick={() => {
                                  void resolveAndSetMaxSpendable({
                                    asset: activeCardAsset,
                                    setPreview: setCardFundFeePreview,
                                    setAmount: setCardFundAmount,
                                    kemCount: 0,
                                    nOut: NOTES_CREATED.publicPayout,
                                  });
                                }}
                                style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 11.5, color: "var(--vault)", textDecoration: "underline" }}
                              >
                                {checkingSpendMax ? "Checking max…" : "Max"}
                              </button>
                            )}
                          </div>
                          <span style={{ fontSize: 12, color: "var(--muted)" }}>
                            Available shielded {tokenLabel(activeCardAsset)}:{" "}
                            <strong style={{ color: "var(--ink)" }}>{shieldedText(activeCardAsset)} {tokenLabel(activeCardAsset)}</strong>
                          </span>
                          <input
                            name="cardFundAmount"
                            {...fieldFeedback("cardFundAmount", loadError)}
                            aria-label="Amount to load onto Spending Card"
                            type="text"
                            inputMode="decimal"
                            value={cardFundAmount}
                            onChange={(e) => {
                              maxResolveSeqRef.current += 1;
                              setSpendMax(null);
                              if (checkAmount(e.target.value, activeCardAsset.decimals).amount !== fundInput.amount) setCardFundFeePreview(null);
                              setCardFundAmount(e.target.value);
                            }}
                            placeholder={`Amount (${tokenLabel(activeCardAsset)})`}
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                          />
                          <FieldError name="cardFundAmount" error={loadError} />
                          {!loadQuote.error && maxProblem}
                          {submissionMode === "direct" && <DirectAdvance notes={directInputs} publicSol={publicSol} />}
                          {!activeCardFundFeePreview && quoteStatus(loadQuote)}
                          {activeCardFundFeePreview && (
                            <span style={{ fontSize: 11.5, fontFamily: "var(--font-mono)", color: "var(--muted)" }}>
                              Gateway fee: {formatBalance(activeCardFundFeePreview.feeLam, activeCardAsset.decimals)} {tokenLabel(activeCardAsset)}
                              {fundDebit.total && <strong> · Vault total {fundDebit.total}</strong>}
                              {feeBasisLabel({ selectedNotes: activeCardFundFeePreview.selectedNotes })}{" "}
                              <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                              <GatewayFeeWarning payment={{ amount: fundInput.amount, fee: activeCardFundFeePreview.feeLam }} verdict={previewVerdict(activeCardFundFeePreview, activeCardAsset, cardFundAmount)} asset={feeAssetOf(activeCardAsset)} />
                            </span>
                          )}
                          <CardIssuerFee estimate={loadCredit} decimals={activeCardAsset.decimals} symbol={tokenLabel(activeCardAsset)} destination="Card" />
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={Boolean(opBusy) || !ledger || Boolean(syncError) || !cardAccess.canSpend || !fundInput.amount || checkingSpendMax || !canSubmit(activeCardFundFeePreview) || Boolean(loadError) || activeCardAsset.shieldedBalance <= 0n}
                            onClick={handleFundCardPrivately}
                            style={{ padding: "9px 14px", fontSize: 13 }}
                          >
                            Load privately
                          </button>
                          {submissionMode !== "direct" && <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />}
                        </div>

                        <div style={{ padding: 16, border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10 }}>
                          <strong style={{ fontSize: 13.5 }}>Pay from Card</strong>
                          {cardLiveInfo.balance <= 0n && (
                            <span style={{ fontSize: 12, color: "var(--muted)" }}>
                              Load funds onto this Card first.
                            </span>
                          )}
                          <input
                            name="cardPayRecipient"
                            {...fieldFeedback("cardPayRecipient", cardRecipientError)}
                            aria-label="Spending Card recipient Solana address"
                            type="text"
                            value={cardPayRecipient}
                            onChange={(e) => {
                              if (e.target.value.trim() !== cardAddress) setCardPayFeePreview(null);
                              setCardPayRecipient(e.target.value);
                            }}
                            placeholder="Recipient Solana address"
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                          />
                          <FieldError name="cardPayRecipient" error={cardRecipientError} />
                          <input
                            name="cardPayAmount"
                            {...fieldFeedback("cardPayAmount", tapError)}
                            aria-label="Spending Card payment amount"
                            type="text"
                            inputMode="decimal"
                            value={cardPayAmount}
                            onChange={(e) => {
                              if (checkAmount(e.target.value, activeCardAsset.decimals).amount !== payInput.amount) setCardPayFeePreview(null);
                              setCardPayAmount(e.target.value);
                            }}
                            placeholder={`Amount (${tokenLabel(activeCardAsset)})`}
                            style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                          />
                          <FieldError name="cardPayAmount" error={tapError} />
                          {submissionMode === "direct" && <DirectAdvance tap={activeCardAsset.isNativeSol ? "sol" : "token"} publicSol={publicSol} />}
                          {!activeCardPayFeePreview && quoteStatus(tapQuote)}
                          {activeCardPayFeePreview && (
                            <span style={{ fontSize: 11.5, fontFamily: "var(--font-mono)", color: "var(--muted)" }}>
                              Gateway fee: {formatBalance(activeCardPayFeePreview.feeLam, activeCardAsset.decimals)} {tokenLabel(activeCardAsset)}{" "}
                              <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                              {payDebit.total && <strong> · Card total {payDebit.total}</strong>}
                              <GatewayFeeWarning payment={{ amount: payInput.amount, fee: activeCardPayFeePreview.feeLam }} verdict={previewVerdict(activeCardPayFeePreview, activeCardAsset, cardPayAmount)} asset={feeAssetOf(activeCardAsset)} />
                            </span>
                          )}
                          <CardIssuerFee estimate={tapCredit} decimals={activeCardAsset.decimals} symbol={tokenLabel(activeCardAsset)} destination="Recipient" />
                          <button
                            type="button"
                            className="btn-primary"
                            disabled={
                              Boolean(opBusy) || !cardAccess.canSpend ||
                              !payInput.amount || !canSubmit(activeCardPayFeePreview) || Boolean(tapError) ||
                              !cardPayRecipient.trim() || Boolean(cardRecipientError) ||
                              cardLiveInfo.balance <= 0n
                            }
                            onClick={handleCardPay1Tx}
                            style={{ padding: "9px 14px", fontSize: 13 }}
                          >
                            Pay from Card
                          </button>
                          <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                        </div>
                      </div>
                    )}

                    {cardLiveInfo?.exists && !cardLookupError && (
                      <CardReclaim
                        key={`${cardInfoScope}:${cardLiveInfo.address}:${cardLiveInfo.balance}:${formatTransferFeeKey(activeCardAsset)}:${cardAccess.canOpen}`}
                        card={cardLiveInfo}
                        asset={activeCardAsset}
                        cluster={cluster}
                        name={cardTitle}
                        canReplace={cardAccess.canOpen}
                        disabled={Boolean(opBusy) || !connectedPubkey}
                        onConfirm={(reviewed, replace) => void handleCardReclaim(reviewed, replace)}
                      />
                    )}
                  </div>
                )}

                {/* TAB 5: PRIVATE DEFI (Composable Escrow CPI — Swap live + Vaults & Custom Program previews) */}
                {walletTab === "defi" && activeAsset && (
                  <div id="wallet-panel-defi" role="tabpanel" aria-labelledby="wallet-tab-defi" style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 660 }}>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                      {(
                        [
                          ["swap", "Swap (Live · Mainnet)"],
                          ["vaults", "Yield & lending (SDK)"],
                          ["custom", "Custom Solana program"],
                        ] as const
                      ).map(([subId, subLabel]) => (
                        <button
                          key={subId}
                          type="button"
                          aria-pressed={defiSubView === subId}
                          className={defiSubView === subId ? "btn-primary" : "btn-secondary"}
                          style={{ padding: "6px 12px", fontSize: 12.5 }}
                          onClick={() => setDefiSubView(subId)}
                        >
                          {subLabel}
                        </button>
                      ))}
                    </div>

                    {defiSubView === "swap" ? (
                      <>
                        {cluster !== "devnet" && !activeAsset.isNativeSol && emptyVaultNotice}
                        <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                          Routes shielded <strong style={{ color: "var(--ink)" }}>{tokenLabel(activeAsset)}</strong> through a one-time escrow into your chosen Solana aggregator{" "}
                          <strong style={{ color: "var(--ink)" }}>
                            (Auto routes across {activeAutoVenueNames(swapProviders).join(", ")}
                            {swapProviders.bloxroute && swapProviders.bloxrouteMode !== "production"
                              ? "; bloXroute public-testing endpoint selectable manually"
                              : ""}
                            ; all 6 adapters &amp; custom routers available via SDK)
                          </strong>{" "}
                          and re-shields the output—plus any partial fill—back into a private note.
                        </div>
                        <div style={{ fontSize: 12.5, color: "var(--muted)", padding: "9px 12px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", lineHeight: 1.5 }}>
                          <strong>Cost &amp; visibility:</strong> Your wallet temporarily advances <code>0.095 SOL</code> or more, depending on the accounts the swap has to open, to a disposable signer. Unused SOL and temporary buffer rent return automatically; the rent of a new token vault or ledger page does not. Trade pair, amount, escrow address, and timing are public on Solana while funding note and output ownership stay hidden.
                        </div>
                        {cluster === "devnet" && (
                          <div style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, color: "var(--ink-secondary)" }}>
                            Swaps run on <strong>Mainnet</strong> only. On Mainnet you use real funds.{" "}
                            <button type="button" className="wallet-text-action" onClick={() => setCluster("mainnet-beta")}>
                              Switch to Mainnet
                            </button>
                          </div>
                        )}
                        {activeAsset.isNativeSol && (
                          <div style={{ padding: "9px 12px", borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                            <span style={{ color: "var(--ink-secondary)" }}>
                              Private escrow swaps settle on SPL &amp; Token-2022 mints. Select WSOL (or any SPL token) to swap.
                            </span>
                            {wsolAsset && (
                              <button
                                type="button"
                                className="btn-secondary"
                                style={{ padding: "5px 10px", fontSize: 12 }}
                                onClick={() => {
                                  invalidateSwapQuote();
                                  setSelectedAssetKey(wsolAsset.assetKey);
                                }}
                              >
                                Switch to WSOL
                              </button>
                            )}
                          </div>
                        )}
                        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 200px), 1fr))", gap: 10 }}>
                          <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                              <label htmlFor="swapAmount">Input amount ({tokenLabel(activeAsset)})</label>
                              {vaultBalanceReady && activeAsset.shieldedBalance > 0n && !activeAsset.isNativeSol && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    invalidateSwapQuote();
                                    setSwapAmount(formatTokenAmount(maxSwapSingleNoteAtomic, activeAsset.decimals, activeAsset.decimals));
                                  }}
                                  style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 11.5, color: "var(--vault)", textDecoration: "underline" }}
                                >
                                  Max{activeAssetNotes.length > 1 ? " (largest note: " : " ("}
                                  {formatBalance(maxSwapSingleNoteAtomic, activeAsset.decimals)})
                                </button>
                              )}
                            </div>
                            <input
                              id="swapAmount"
                              name="swapAmount"
                              {...fieldFeedback("swapAmount", swapInput.error)}
                              type="text"
                              inputMode="decimal"
                              value={swapAmount}
                              onChange={(e) => {
                                invalidateSwapQuote();
                                setSwapAmount(e.target.value);
                              }}
                              placeholder="0.00"
                              style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                            />
                            <FieldError name="swapAmount" error={swapInput.error} />
                            {!activeAsset.isNativeSol && ledger && swapInput.amount > maxSwapSingleNoteAtomic && (
                              <span role="note" style={{ fontSize: 12, color: "var(--muted)" }}>
                                You can check prices. To swap, {swapInput.amount > activeAsset.shieldedBalance
                                  ? `shield enough ${tokenLabel(activeAsset)} to cover this amount.`
                                  : "combine notes in Private Send or use the largest note."}
                              </span>
                            )}
                          </div>
                          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                            <span>Output asset</span>
                            <select
                              name="swapOutAsset"
                              value={swapOutAssetKey}
                              onChange={(e) => {
                                invalidateSwapQuote();
                                setSwapOutAssetKey(e.target.value);
                              }}
                              style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12.5 }}
                            >
                              <option value="">Choose output asset…</option>
                              {ownedDropdownAssets.filter((a) => !a.isNativeSol && a.mint !== activeAsset.mint).length > 0 && (
                                <optgroup label="Your Wallet & Shielded Vault">
                                  {ownedDropdownAssets
                                    .filter((a) => !a.isNativeSol && a.mint !== activeAsset.mint)
                                    .map((a) => (
                                      <option key={a.assetKey} value={a.assetKey}>
                                        {tokenLabel(a)} ({shortMintLabel(a.mint)})
                                      </option>
                                    ))}
                                </optgroup>
                              )}
                              {otherDropdownAssets.filter((a) => !a.isNativeSol && a.mint !== activeAsset.mint).length > 0 && (
                                <optgroup label="Other Assets">
                                  {otherDropdownAssets
                                    .filter((a) => !a.isNativeSol && a.mint !== activeAsset.mint)
                                    .map((a) => (
                                      <option key={a.assetKey} value={a.assetKey}>
                                        {tokenLabel(a)} ({shortMintLabel(a.mint)})
                                      </option>
                                    ))}
                                </optgroup>
                              )}
                            </select>
                          </label>
                        </div>
                        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 190px), 1fr))", gap: 10 }}>
                          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
                            <span style={{ color: "var(--muted)" }}>Aggregator</span>
                            <select
                              name="swapVenue"
                              value={swapVenue}
                              onChange={(e) => {
                                invalidateSwapQuote();
                                setFailedAggregators([]);
                                setSwapVenue(e.target.value as WebSwapVenueId);
                              }}
                              style={{ ...INPUT_STYLE, fontSize: 13 }}
                            >
                              <option value="auto">Auto (Best price)</option>
                              <option value="jupiter">Jupiter</option>
                              <option value="bloxroute">
                                {swapProviders.bloxrouteMode === "production" ? "bloXroute (Blox)" : "bloXroute (public testing)"}
                              </option>
                              <option value="titan" disabled={!swapProviders.titan}>
                                {swapProviders.titan ? "Titan" : "Titan (SDK / self-hosted key)"}
                              </option>
                              <option value="dflow" disabled={!swapProviders.dflow}>
                                {swapProviders.dflow ? "DFlow" : "DFlow (SDK / self-hosted key)"}
                              </option>
                              <option value="okx" disabled={!swapProviders.okx}>
                                {swapProviders.okx ? "OKX" : "OKX (SDK / self-hosted key)"}
                              </option>
                            </select>
                          </label>
                          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
                            <span style={{ color: "var(--muted)" }}>Max slippage (10–5000 bps)</span>
                            <input
                              name="swapSlippageBps"
                              {...fieldFeedback("swapSlippageBps", slippageError)}
                              type="text"
                              inputMode="numeric"
                              value={swapSlippageBps}
                              onChange={(e) => {
                                invalidateSwapQuote();
                                setSwapSlippageBps(e.target.value);
                              }}
                              style={INPUT_STYLE}
                            />
                            <FieldError name="swapSlippageBps" error={slippageError} />
                            {!slippageError && Number(swapSlippageBps) <= 500 && (
                              <span style={{ fontSize: 12, color: "var(--muted)" }}>Up to {Number(swapSlippageBps) / 100}% below the quote</span>
                            )}
                            {!slippageError && Number(swapSlippageBps) > 500 && (
                              <span role="alert" style={{ fontSize: 11.5, color: "#9a5b0c", marginTop: 2 }}>
                                High slippage ({Number(swapSlippageBps) / 100}%) — you could receive significantly less than quoted.
                              </span>
                            )}
                          </label>
                        </div>
                        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={quotingSwap || cluster === "devnet" || !swapInput.amount || Boolean(slippageError) || !swapOutAsset || swapOutAsset.mint === activeAsset.mint || activeAsset.isNativeSol}
                            onClick={() => void handleQuotePrivateSwap()}
                            aria-describedby={swapQuoteError ? "swapQuote-error" : undefined}
                            style={{ padding: "10px 14px", fontSize: 13.5 }}
                          >
                            {quotingSwap ? <Loader2 size={13} className="animate-spin" /> : <ArrowLeftRight size={13} />}{" "}
                            {quotingSwap ? "Getting quote…" : swapQuoteError ? "Retry quote" : "Get live quote"}
                          </button>
                          <button
                            type="button"
                            className="btn-primary"
                            disabled={
                              Boolean(opBusy) || cluster === "devnet" || activeAsset.isNativeSol ||
                              Boolean(connectedPubkey && (!ledger || syncError || !quoteMatchesSwap || !swapInput.amount ||
                                swapInput.amount > maxSwapSingleNoteAtomic || slippageError))
                            }
                            onClick={() => (connectedPubkey ? void handleExecutePrivateSwap() : void handleConnectWallet())}
                            style={{ padding: "10px 16px", fontSize: 13.5 }}
                          >
                            {cluster === "devnet" ? "Swap unavailable on Devnet" : connectedPubkey ? "Execute Private Swap" : "Connect wallet to Swap"}
                          </button>
                          {activeAssetNotes.length >= 2 && (
                            <button
                              type="button"
                              className="btn-secondary"
                              style={{ padding: "10px 13px", fontSize: 12.5 }}
                              onClick={() => selectWalletTab("send")}
                            >
                              Combine notes first
                            </button>
                          )}
                        </div>
                        <FieldError name="swapQuote" error={swapQuoteError} />
                        {swapVenue === "auto" && failedAggregators.length > 0 && (
                          <div role="status" style={{ fontSize: 12.5, color: "var(--muted)" }}>
                            Not asking {failedAggregators.map((id) => venueLabel(id, swapProviders)).join(", ")}, whose route just failed.{" "}
                            <button type="button" className="btn-secondary" style={{ fontSize: 12, padding: "4px 8px" }} disabled={quotingSwap || Boolean(opBusy)} onClick={() => {
                              invalidateSwapQuote();
                              setFailedAggregators([]);
                            }}>
                              Ask again
                            </button>
                          </div>
                        )}
                        {quoteMatchesSwap && swapQuote && swapOutAsset && (
                          <div style={{ padding: 12, borderRadius: 4, border: "1px solid var(--vault-rule)", background: "var(--vault-tint)", fontSize: 12.5, fontFamily: "var(--font-mono)", lineHeight: 1.55 }}>
                            <div>
                              <strong>You swap:</strong> {formatBalance(swapQuote.inAmount, activeAsset.decimals)} {tokenLabel(activeAsset)} →{" "}
                              <strong>Est. net Vault credit:</strong>{" "}
                              {formatBalance(swapQuote.outAmount, swapOutAsset.decimals)} {tokenLabel(swapOutAsset)}
                              {swapQuote.outT22Fee > 0n && (
                                <span style={{ color: "var(--muted)" }}>
                                  {" "}
                                  (after {formatBalance(swapQuote.outT22Fee, swapOutAsset.decimals)} {tokenLabel(swapOutAsset)} Token-2022 re-shield fee from{" "}
                                  {formatBalance(swapQuote.grossOutAmount, swapOutAsset.decimals)} gross)
                                </span>
                              )}
                            </div>
                            <div>
                              Signed net minimum floor:{" "}
                              {formatBalance(swapQuote.minOut, swapOutAsset.decimals)} {tokenLabel(swapOutAsset)}{" "}
                              · Route: {venueLabel(swapQuote.provider, swapProviders)} (Mainnet
                              {swapQuote.requestedVenue === "auto" && swapQuote.candidates.filter((c) => c.outAmount).length > 1
                                ? ` · best of ${swapQuote.candidates.filter((c) => c.outAmount).length} live quotes`
                                : ""}
                              ) · Impact:{" "}
                              {priceImpactText(swapQuote.priceImpactPct)}
                            </div>
                          </div>
                        )}
                      </>
                    ) : defiSubView === "vaults" ? (
                      <div style={{ padding: 16, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10, fontSize: 13, lineHeight: 1.55 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          <strong>Private lending &amp; yield vaults (protocol-neutral)</strong>
                          <span style={{ fontFamily: "var(--font-mono)", fontSize: 11, padding: "2px 8px", borderRadius: 3, border: "1px solid var(--rule)", background: "var(--sheet)" }}>
                            Integration examples (SDK)
                          </span>
                        </div>
                        <p style={{ margin: 0, color: "var(--ink-secondary)" }}>
                          Audren never locks you into one lending protocol. Any Solana lending market or yield vault that accepts an SPL asset and mints a receipt/share token integrates via one of two permissionless patterns:
                        </p>
                        <ul style={{ margin: 0, paddingLeft: 18, color: "var(--ink-secondary)", display: "flex", flexDirection: "column", gap: 5 }}>
                          <li>
                            <strong>Kamino Lending (<code>KLend</code>) &amp; readonly-authority markets — Direct Escrow CPI (<code>0x0D</code> → <code>0x0E</code>):</strong>{" "}
                            <code>KaminoPrivateClient</code> builds the exact 12-account <code>KLend</code> supply/redeem instruction plus permissionless <code>refreshReserve</code> targeting Audren&apos;s one-time escrow PDA (~1.3M CU free) and shields cTokens back into your Vault.
                          </li>
                          <li>
                            <strong>Jupiter Lend Earn (<code>jlUSDC</code> / <code>jlWSOL</code>) &amp; Kamino Vaults (<code>KVault</code>) — Seed-derived 2-step disposable signer (<code>0x04</code> → protocol → sweep <code>0x03</code>):</strong>{" "}
                            Protocols whose Anchor IDL requires a mutable signer run via a seed-derived disposable signer (<code>deriveDefiBurnerSigner</code> + <code>JupiterLendPrivateClient</code> / <code>KaminoPrivateClient</code> planning metadata / generic <code>planEphemeralSignerDefi</code>), read the exact live share balance after Step A, and sweep 100% into <code>0x03 DepositMasp</code> + <code>CloseAccount</code> in Step B. Burner address, target program, token pair, amounts, and timing are public on Solana while funding note and output ownership stay shielded.
                          </li>
                        </ul>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                          <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer" className="btn-secondary" style={{ display: "inline-flex", padding: "8px 13px", fontSize: 12.5 }}>
                            Run Kamino &amp; Jupiter Lend SDK examples <ArrowUpRight size={13} />
                          </a>
                          <Link href="/developers/" className="btn-secondary" style={{ display: "inline-flex", padding: "8px 13px", fontSize: 12.5 }}>
                            View Escrow CPI developer guide <ArrowRight size={13} />
                          </Link>
                        </div>
                      </div>
                    ) : (
                      <div style={{ padding: 16, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", display: "flex", flexDirection: "column", gap: 10, fontSize: 13, lineHeight: 1.55 }}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                          <strong>Invoke any compatible Solana program (or call Audren via CPI)</strong>
                          <span style={{ fontFamily: "var(--font-mono)", fontSize: 11, padding: "2px 8px", borderRadius: 3, border: "1px solid var(--rule)", background: "var(--sheet)" }}>
                            Developer preview
                          </span>
                        </div>
                        <p style={{ margin: 0, color: "var(--ink-secondary)" }}>
                          Audren is an unopinionated Solana privacy primitive with two-way composability:
                        </p>
                        <ul style={{ margin: 0, paddingLeft: 18, color: "var(--ink-secondary)", display: "flex", flexDirection: "column", gap: 4 }}>
                          <li><strong>Outbound Escrow CPI (<code>0x05</code> / <code>0x0D</code>–<code>0x0E</code>):</strong> Your app supplies any compatible router/program ID, up to 64 accounts, instruction bytes, and a minimum output floor.</li>
                          <li><strong>1-TX Card Swap with Atomic Re-Shield (<code>0x12 CardSwap</code>, <code>CARD_FLAG_RE_SHIELD = 0x04</code>):</strong> Swaps directly from a Spending Card through any compatible DEX router in one Solana transaction and optionally re-shields proceeds straight into a private Vault note.</li>
                          <li><strong>Inbound Program CPI (<code>#![no_std] audren-cpi</code>, <code>0x03 DepositMasp</code>):</strong> Any Solana program (payroll, merchant checkout, settlement vault) can shield SOL or SPL/Token-2022 directly into the shared pool via <code>cpi_deposit_sol</code> / <code>cpi_deposit_token</code>, or use <code>cpi_deposit_sol_defi_dst</code> / <code>cpi_deposit_token_defi_dst</code> (<code>DEP_FLAG_HAS_DEFI_DST = 0x04</code>) for deterministic zero-X-Wing vault-note outputs.</li>
                        </ul>
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                          <Link href="/developers/" className="btn-secondary" style={{ display: "inline-flex", padding: "8px 13px", fontSize: 12.5 }}>
                            Developers &amp; Zero-SDK Guide <ArrowRight size={13} />
                          </Link>
                          <a href={AUDREN.githubExamples} target="_blank" rel="noreferrer" className="btn-secondary" style={{ display: "inline-flex", padding: "8px 13px", fontSize: 12.5 }}>
                            Browse custom CPI examples <ArrowUpRight size={13} />
                          </a>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* TAB 6: WITHDRAW / FULL EXIT */}
                {walletTab === "exit" && activeAsset && (
                  <div id="wallet-panel-exit" role="tabpanel" aria-labelledby="wallet-tab-exit" style={{ display: "flex", flexDirection: "column", gap: 14, maxWidth: 620 }}>
                    {emptyVaultNotice}
                    <div style={{ fontSize: 13.5, color: "var(--muted)", lineHeight: 1.55 }}>
                      {!emptyVaultNotice && (
                        <>Available to withdraw <strong style={{ color: "var(--ink)" }}>{shieldedText(activeAsset)} {tokenLabel(activeAsset)}</strong>.{" "}</>
                      )}
                      Withdraw to a public Solana address. Any change stays private in your Vault.
                    </div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <label htmlFor="exitRecipient">Destination Solana address</label>
                      {connectedPubkey && exitRecipient.trim() !== connectedPubkey && (
                        <button type="button" className="wallet-text-action" onClick={() => {
                          exitRecipientManualRef.current = false;
                          setExitRecipient(connectedPubkey);
                        }}>Use my wallet ({shortHash(connectedPubkey)})</button>
                      )}
                      <input
                        id="exitRecipient"
                        name="exitRecipient"
                        {...fieldFeedback("exitRecipient", exitRecipientError)}
                        type="text"
                        value={exitRecipient}
                        onChange={(e) => {
                          exitRecipientManualRef.current = true;
                          setExitRecipient(e.target.value);
                        }}
                        placeholder="Enter a Solana wallet address…"
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)", fontSize: 12 }}
                      />
                      <FieldError name="exitRecipient" error={exitRecipientError} />
                    </div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 13 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                        <label htmlFor="exitAmount">Amount ({tokenLabel(activeAsset)})</label>
                        {vaultBalanceReady && activeAssetNotes.length > 0 && (
                          <button
                            type="button"
                            aria-pressed={exitAmount === null}
                            onClick={() => {
                              setExitAmount(exitAmount === null ? "" : null);
                              setExitPreview(null);
                              setExitPreviewCtx(null);
                            }}
                            style={{ background: "none", border: "none", padding: 0, cursor: "pointer", fontSize: 12, color: "var(--vault)", textDecoration: "underline" }}
                          >
                            {exitAmount === null ? "Clear Max" : "Max available now"}
                          </button>
                        )}
                      </div>
                      <input
                        id="exitAmount"
                        name="exitAmount"
                        {...fieldFeedback("exitAmount", exitInput.error)}
                        type="text"
                        inputMode="decimal"
                        value={exitAmount ?? ""}
                        onChange={(e) => {
                          setExitAmount(e.target.value);
                          setExitPreview(null);
                          setExitPreviewCtx(null);
                        }}
                        placeholder={exitAmount === null ? "Maximum available now" : "0.00"}
                        style={{ ...INPUT_STYLE, fontFamily: "var(--font-mono)" }}
                      />
                      <FieldError name="exitAmount" error={exitInput.error} />
                    </div>
                    {exitAmount === null && (
                      <div role="status" style={{ fontSize: 12.5, color: "var(--muted)" }}>
                        Max uses up to two notes in this withdrawal. Enter an amount to withdraw less.
                      </div>
                    )}
                    {routeReady && exitReady && exitRecipient.trim() && !exitRecipientError && !activeExitPreview && ledger && !syncError && activeAssetNotes.length > 0 && (
                      exitPreviewError
                        ? <FeeQuoteIssue error={exitPreviewError} retry={() => setExitQuoteAttempt((n) => n + 1)} retryLabel="Retry preview"
                            disabled={Boolean(opBusy)} onDirect={submissionMode === "direct" || activeAsset.transferFeeEpochUnknown ? undefined : () => setSubmissionMode("direct")} />
                        : <div role="status" style={{ fontSize: 13 }}>Checking the amount and fees…</div>
                    )}
                    {activeExitPreview && (
                      <div style={{ padding: 12, borderRadius: 4, border: "1px solid var(--rule)", background: "var(--paper)", fontSize: 12.5, lineHeight: 1.5 }}>
                        <div>
                          <strong>Route:</strong>{" "}
                          {coversAllExitNotes
                            ? "Full Exit (entire Vault balance for this asset)"
                            : activeExitPreview.route === "full_exit"
                              ? `Withdrawal from ${activeExitPreview.plan.selection.ok ? activeExitPreview.plan.selection.selected.length : 1} of ${activeAssetNotes.length} notes`
                              : humanizeWithdrawalRoute(activeExitPreview.route)}
                        </div>
                        <div role="status">{activeExitPreview.summary}</div>
                        {activeExitPreview.route === "consolidate_first" && combining}
                        {exitAmounts && (
                          <div style={{ fontFamily: "var(--font-mono)", marginTop: 4 }}>
                            <div><strong>Recipient gets {formatBalance(activeExitPreview.recipientNet, activeAsset.decimals)} {tokenLabel(activeAsset)}</strong></div>
                            {activeExitPreview.feeAmt > 0n && <div>Gateway fee {formatBalance(activeExitPreview.feeAmt, activeAsset.decimals)} {tokenLabel(activeAsset)}</div>}
                            {exitAmounts.issuerFee > 0n && <div>Issuer fee {formatBalance(exitAmounts.issuerFee, activeAsset.decimals)} {tokenLabel(activeAsset)}</div>}
                            <div>Left in Vault {formatBalance(exitAmounts.remaining, activeAsset.decimals)} {tokenLabel(activeAsset)}</div>
                            {submissionMode === "direct" && activeExitPreview.plan.selection.ok && (
                              <DirectAdvance notes={activeExitPreview.plan.selection.selected.length} publicSol={publicSol} />
                            )}
                            {activeExitPreview.quote && <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />}
                            {activeExitPreview.quote && (
                              <GatewayFeeWarning
                                verdict={previewVerdict(
                                  { feeLam: activeExitPreview.feeAmt, feeMint: activeExitPreview.quote.feeMint },
                                  activeAsset,
                                  "",
                                  activeExitPreview.pubOut > 0n ? activeExitPreview.pubOut : undefined,
                                )}
                                asset={feeAssetOf(activeAsset)}
                              />
                            )}
                          </div>
                        )}
                      </div>
                    )}
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
                      <button
                        type="button"
                        className="btn-primary"
                        disabled={needsDirectPayer || Boolean(opBusy) || !ledger || Boolean(syncError) || activeAsset.shieldedBalance <= 0n || !exitReady || !exitAmounts || !exitRecipient.trim() || Boolean(exitRecipientError) || ledger?.config.paused === PAUSE_STATE.HARD}
                        onClick={handleWithdrawOrExit}
                        style={{ padding: "11px 18px", fontSize: 14 }}
                      >
                        <ArrowUpFromLine size={14} />{" "}
                        {coversAllExitNotes ? `Full Exit ${tokenLabel(activeAsset)}` : `Withdraw ${tokenLabel(activeAsset)}`}
                      </button>
                      <ThirdPartyGatewayMarker host={thirdPartyGatewayHost} />
                    </div>
                  </div>
                )}
                </fieldset>
              </div>

              {/* Privacy Lens */}
              <DemoPrivacyLens
                lens={lens}
                onLensChange={setLens}
                cluster={cluster}
                compactAddress={shortAddressWorks(directoryState) ? compactAddr : fullAddr}
                poolPda={maspPoolPda(AUDREN.programId, 0).address}
                vaultAuthPda={vaultAuthPda(AUDREN.programId, 0, activeAsset?.assetId ?? deriveNativeSolAssetId()).address}
                gatewayHost={activeGatewayHost ?? (submissionMode === "direct" ? "Direct Self-Pay" : "No gateway selected")}
                submissionMode={submissionMode}
                shieldedNoteCount={recoveredNotes.length}
                poolBundleCount={ledger ? String(ledger.pool.nextSeq) : undefined}
              />

              <div style={{ textAlign: "right", fontSize: 12.5, color: "var(--muted)" }}>
                Want to run your own independent relayer?{" "}
                <Link href="/gateways/" style={{ textDecoration: "underline", color: "var(--vault)" }}>
                  Deploy an Audren Gateway
                </Link>
              </div>
            </div>
          )}
        </div>
      </main>
      <SiteFooter current={mode === "permissions" ? "permissions" : "demo"} sandboxHref={sandboxHref} cluster={cluster} />
    </div>
  );
}
