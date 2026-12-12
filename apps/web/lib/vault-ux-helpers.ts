import {
  NUM_ESCROW_SHARDS,
  checkGatewayPreIxCompatibility,
  type RelayInfoResponse,
  type SolanaInstructionPayload,
  type SyncSummary,
} from '@audren-xyz/sdk'
import { shortHash } from '@/lib/protocol'
import type { StoryboardReceipt } from '@/components/DemoPrivacyLens'

export type VaultCluster = 'mainnet' | 'devnet'

// ============================================================================
// 1. Pending Send / Withdraw Guard & Receipt Consistency
// ============================================================================

export type PendingSubmissionMode = 'send' | 'withdraw'

export interface PendingSubmissionState {
  mode: PendingSubmissionMode
  signature: string | null
  cluster: VaultCluster
  nf0Pda: string
  /** True ONLY when the submitted signature explicitly failed on-chain while the input note was spent by another tx. */
  conflict?: boolean
  /** True when the input note is already observed spent on-chain while our tx status is still unconfirmed or missing a signature. */
  spentUnconfirmed?: boolean
}

export type PendingResolutionOutcome = 'confirmed' | 'failed' | 'conflict' | 'spent_unconfirmed'
export type PendingCheckDecision = PendingResolutionOutcome | 'still_pending'

export interface PendingTxStatusLike {
  found?: boolean
  confirmed: boolean
  failed: boolean
}

/**
 * Determine how to reconcile a pending Send or Withdraw given RPC signature status
 * and whether `nf0Pda` is observed spent on-chain.
 *
 * Critical invariant:
 * - Observing `nf0Pda` spent while `txStatus` is missing (`found: false`) or still
 *   unconfirmed (`confirmed: false, failed: false`) does NOT prove our transaction
 *   failed or was beat by another spend. It returns `'spent_unconfirmed'` so the
 *   retry guard stays active AND the receipt remains visibly pending (never
 *   mislabeled as "Failed on Solana").
 * - `'conflict'` is returned ONLY when our transaction explicitly failed on-chain
 *   (`txStatus.failed === true`) while the input note was spent by another transaction.
 */
export function decidePendingSubmissionResolution(params: {
  txStatus?: PendingTxStatusLike | null
  nfSpentOnChain: boolean
}): PendingCheckDecision {
  const { txStatus, nfSpentOnChain } = params
  if (txStatus && txStatus.confirmed && !txStatus.failed) {
    return 'confirmed'
  }
  if (txStatus && txStatus.failed) {
    return nfSpentOnChain ? 'conflict' : 'failed'
  }
  if (nfSpentOnChain) {
    return 'spent_unconfirmed'
  }
  return 'still_pending'
}

/**
 * Serialize ONLY minimal reconciliation identifiers (zero plaintext recipient,
 * mint, amount, or memo) so locking the Vault never leaves private payment
 * metadata readable in sessionStorage.
 */
export function serializePersistedPendingSubmission(state: PendingSubmissionState): string {
  return JSON.stringify({
    mode: state.mode,
    signature: state.signature,
    cluster: state.cluster,
    nf0Pda: state.nf0Pda,
    conflict: Boolean(state.conflict),
    spentUnconfirmed: Boolean(state.spentUnconfirmed),
  })
}

export function parsePersistedPendingSubmission(
  raw: string,
  expectedCluster: VaultCluster,
): { state: PendingSubmissionState; needsRewrite: boolean } | null {
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
    if (parsed.cluster !== expectedCluster) return null
    if (typeof parsed.nf0Pda !== 'string' || parsed.nf0Pda.length === 0) return null
    if (parsed.signature !== null && typeof parsed.signature !== 'string') return null
    const rawMode = parsed.mode
    if (rawMode !== undefined && rawMode !== 'send' && rawMode !== 'withdraw') return null
    const mode: PendingSubmissionMode = rawMode === 'withdraw' ? 'withdraw' : 'send'
    const state: PendingSubmissionState = {
      mode,
      signature: parsed.signature,
      cluster: expectedCluster,
      nf0Pda: parsed.nf0Pda,
      conflict: Boolean(parsed.conflict),
      spentUnconfirmed: Boolean(parsed.spentUnconfirmed),
    }
    const allowedKeys = new Set([
      'mode',
      'signature',
      'cluster',
      'nf0Pda',
      'conflict',
      'spentUnconfirmed',
    ])
    const needsRewrite =
      rawMode === undefined ||
      parsed.spentUnconfirmed === undefined ||
      Object.keys(parsed).some((k) => !allowedKeys.has(k))
    return { state, needsRewrite }
  } catch {
    return null
  }
}

/**
 * Reconcile the displayed `StoryboardReceipt` with an on-chain resolution for
 * a pending Send or Withdraw transaction.
 *
 * Guarantees:
 * - An older status response whose signature does not match `currentReceipt.signature`
 *   leaves the newer receipt completely untouched.
 * - Confirmed outcomes flip `pending: false, failed: false` and restore `settledSummary`
 *   when captured at broadcast time.
 * - `'spent_unconfirmed'` keeps `pending: true, failed: false` so an unresolved tx
 *   whose note is observed spent is NEVER mislabeled as "Failed on Solana".
 * - Explicit `'failed'` and `'conflict'` outcomes flip `pending: false, failed: true`.
 */
export function reconcileReceiptWithPendingOutcome(
  currentReceipt: StoryboardReceipt | null,
  targetSignature: string | null,
  outcome: PendingResolutionOutcome,
  mode: PendingSubmissionMode,
): StoryboardReceipt | null {
  if (!currentReceipt || !targetSignature) return currentReceipt
  if (currentReceipt.signature !== targetSignature) return currentReceipt
  const actionLabel = mode === 'withdraw' ? 'withdrawal' : 'private send'
  const verifyTarget =
    mode === 'withdraw' ? 'verify destination balances' : 'verify with the recipient'
  if (outcome === 'confirmed') {
    const fallbackSummary =
      currentReceipt.pending || currentReceipt.failed
        ? `Confirmed on Solana: previous ${actionLabel} settled on-chain.`
        : currentReceipt.summary
    return {
      ...currentReceipt,
      pending: false,
      failed: false,
      summary: currentReceipt.settledSummary ?? fallbackSummary,
    }
  }
  if (outcome === 'spent_unconfirmed') {
    return {
      ...currentReceipt,
      pending: true,
      failed: false,
      summary: `The input note is already marked spent on-chain while confirmation for this ${actionLabel} is still pending on RPC. Keep waiting before retrying; verify on Solscan and sync again shortly.`,
    }
  }
  if (outcome === 'conflict') {
    return {
      ...currentReceipt,
      pending: false,
      failed: true,
      summary: `Conflict detected: this ${actionLabel} transaction failed on Solana, while its input note was spent by another transaction. Sync your vault and ${verifyTarget} before retrying.`,
    }
  }
  return {
    ...currentReceipt,
    pending: false,
    failed: true,
    summary: `This ${actionLabel} failed on Solana. No shielded balance was spent by this transaction; sync your vault before retrying.`,
  }
}

// ============================================================================
// 2. Bounded, Cancellable Multi-Pass Wallet Recovery Sync
// ============================================================================

export interface SyncCursorSnapshot {
  nextMemoIndex: bigint
  scannedBundles: bigint
  nextNfIndex: bigint
  verifiedNfHorizon: bigint
  finalizedSubrootsCount: number
}

export interface SyncableStoreLike {
  nextMemoIndex: bigint
  nextNfIndex: bigint
  verifiedNfHorizon: bigint
  frontierBundleStart: bigint
  frontierBundles: readonly unknown[]
  finalizedSubroots: readonly unknown[]
}

export interface SyncPassProgress {
  pass: number
  scannedMemos: bigint
  targetMemos: bigint
  scannedBundles: bigint
  targetBundles: bigint
  discoveredNotesTotal: number
  markedSpentTotal: number
  fullyCaughtUp: boolean
  summary: SyncSummary
}

export type MultiPassSyncStopReason =
  | 'caught_up'
  | 'cancelled'
  | 'no_progress'
  | 'max_passes'
  | 'error'

export interface MultiPassSyncResult {
  fullyCaughtUp: boolean
  passes: number
  discoveredNotesTotal: number
  markedSpentTotal: number
  stopReason: MultiPassSyncStopReason
  lastSummary: SyncSummary | null
  error?: unknown
}

export const DEFAULT_MAX_SYNC_PASSES = 512

function snapshotStoreCursor(store: SyncableStoreLike): SyncCursorSnapshot {
  return {
    nextMemoIndex: store.nextMemoIndex,
    scannedBundles: store.frontierBundleStart + BigInt(store.frontierBundles.length),
    nextNfIndex: store.nextNfIndex,
    verifiedNfHorizon: store.verifiedNfHorizon,
    finalizedSubrootsCount: store.finalizedSubroots.length,
  }
}

function didSyncCursorAdvance(before: SyncCursorSnapshot, after: SyncCursorSnapshot): boolean {
  return (
    after.nextMemoIndex > before.nextMemoIndex ||
    after.scannedBundles > before.scannedBundles ||
    after.nextNfIndex > before.nextNfIndex ||
    after.verifiedNfHorizon > before.verifiedNfHorizon ||
    after.finalizedSubrootsCount > before.finalizedSubrootsCount
  )
}

/**
 * Drive `syncCompactWalletStore` across multiple bounded passes until the store
 * catches up to the live pool head, pausing cleanly on cancellation, zero cursor
 * progress, bounded pass cap, or RPC errors/rate limits while checkpointing
 * after every partial pass.
 */
export async function runMultiPassWalletSync(params: {
  store: SyncableStoreLike
  syncPass: () => Promise<SyncSummary>
  isCancelled: () => boolean
  onPassComplete?: (progress: SyncPassProgress) => Promise<void> | void
  maxPasses?: number
  yieldBetweenPassesMs?: number
}): Promise<MultiPassSyncResult> {
  const maxPasses = Math.max(1, Math.trunc(params.maxPasses ?? DEFAULT_MAX_SYNC_PASSES))
  const yieldMs = Math.max(0, Math.trunc(params.yieldBetweenPassesMs ?? 0))
  let passes = 0
  let discoveredNotesTotal = 0
  let markedSpentTotal = 0
  let lastSummary: SyncSummary | null = null

  while (passes < maxPasses) {
    if (params.isCancelled()) {
      return {
        fullyCaughtUp: false,
        passes,
        discoveredNotesTotal,
        markedSpentTotal,
        stopReason: 'cancelled',
        lastSummary,
      }
    }

    const before = snapshotStoreCursor(params.store)
    let summary: SyncSummary
    try {
      summary = await params.syncPass()
    } catch (error) {
      return {
        fullyCaughtUp: false,
        passes,
        discoveredNotesTotal,
        markedSpentTotal,
        stopReason: 'error',
        lastSummary,
        error,
      }
    }

    passes += 1
    discoveredNotesTotal += summary.discoveredNotes
    markedSpentTotal += summary.markedSpent
    lastSummary = summary

    const after = snapshotStoreCursor(params.store)
    const progressed = didSyncCursorAdvance(before, after)

    if (params.isCancelled()) {
      return {
        fullyCaughtUp: false,
        passes,
        discoveredNotesTotal,
        markedSpentTotal,
        stopReason: 'cancelled',
        lastSummary,
      }
    }

    if (params.onPassComplete) {
      await params.onPassComplete({
        pass: passes,
        scannedMemos: after.nextMemoIndex,
        targetMemos: summary.treeHeader.nextMemoIndex,
        scannedBundles: after.scannedBundles,
        targetBundles: summary.treeHeader.nextBundleIndex,
        discoveredNotesTotal,
        markedSpentTotal,
        fullyCaughtUp: summary.fullyCaughtUp,
        summary,
      })
    }

    if (summary.fullyCaughtUp) {
      return {
        fullyCaughtUp: true,
        passes,
        discoveredNotesTotal,
        markedSpentTotal,
        stopReason: 'caught_up',
        lastSummary,
      }
    }

    if (!progressed) {
      return {
        fullyCaughtUp: false,
        passes,
        discoveredNotesTotal,
        markedSpentTotal,
        stopReason: 'no_progress',
        lastSummary,
      }
    }

    if (params.isCancelled()) {
      return {
        fullyCaughtUp: false,
        passes,
        discoveredNotesTotal,
        markedSpentTotal,
        stopReason: 'cancelled',
        lastSummary,
      }
    }

    if (yieldMs > 0 && passes < maxPasses) {
      await new Promise((resolve) => setTimeout(resolve, yieldMs))
    }
  }

  return {
    fullyCaughtUp: false,
    passes,
    discoveredNotesTotal,
    markedSpentTotal,
    stopReason: 'max_passes',
    lastSummary,
  }
}

// ============================================================================
// 3. Custom Gateway Escrow Shard & Policy Route Compatibility
// ============================================================================

const ALL_ESCROW_SHARDS: readonly number[] = Array.from(
  { length: NUM_ESCROW_SHARDS },
  (_, idx) => idx,
)

export function getAllowedGatewayEscrowShards(
  info: Pick<RelayInfoResponse, 'escrowShards'> | null | undefined,
): number[] {
  if (!info || !Array.isArray(info.escrowShards) || info.escrowShards.length === 0) {
    return [...ALL_ESCROW_SHARDS]
  }
  const seen = new Set<number>()
  const out: number[] = []
  for (const s of info.escrowShards) {
    if (Number.isInteger(s) && s >= 0 && s < NUM_ESCROW_SHARDS && !seen.has(s)) {
      seen.add(s)
      out.push(s)
    }
  }
  return out.length > 0 ? out : [...ALL_ESCROW_SHARDS]
}

export function pickAllowedEscrowShard(
  allowedShards?: readonly number[] | null,
  randomUint32?: () => number,
): number {
  const candidates =
    allowedShards && allowedShards.length > 0
      ? allowedShards.filter((s) => Number.isInteger(s) && s >= 0 && s < NUM_ESCROW_SHARDS)
      : ALL_ESCROW_SHARDS
  const pool = candidates.length > 0 ? candidates : ALL_ESCROW_SHARDS
  let r: number
  if (randomUint32) {
    r = randomUint32() >>> 0
  } else {
    const arr = new Uint32Array(1)
    crypto.getRandomValues(arr)
    r = arr[0]!
  }
  return pool[r % pool.length]!
}

export function ensureAllowedEscrowShard(
  currentShard: number | null,
  allowedShards?: readonly number[] | null,
  randomUint32?: () => number,
): number {
  const candidates =
    allowedShards && allowedShards.length > 0
      ? allowedShards.filter((s) => Number.isInteger(s) && s >= 0 && s < NUM_ESCROW_SHARDS)
      : ALL_ESCROW_SHARDS
  const pool = candidates.length > 0 ? candidates : ALL_ESCROW_SHARDS
  if (currentShard !== null && pool.includes(currentShard)) {
    return currentShard
  }
  return pickAllowedEscrowShard(pool, randomUint32)
}

export interface GatewayExecRouteCompatibility {
  compatible: boolean
  shardMismatch?: boolean
  reason?: string
}

const DIRECT_SELF_PAY_FALLBACK_NOTE =
  'Switch to a compatible Gateway, or uncheck "Use Audren Gateway" to submit via Direct Self-Pay (note: Direct Self-Pay uses your connected wallet as the public Solana fee payer).'

/**
 * Validate an `ExecViaEscrow` (`0x15`) route against a Gateway's advertised `/v1/info`
 * policy (`escrowShards`, `policy.allowedTargetPrograms`, and `policy.allowedPreIxRules`)
 * BEFORE note consolidation or local proving.
 */
export function checkGatewayExecRouteCompatibility(
  info: RelayInfoResponse,
  params: {
    escrowShard: number
    targetProgramId?: string | null
    targetLabel?: string
    preInstructions?: readonly SolanaInstructionPayload[]
  },
): GatewayExecRouteCompatibility {
  const allowedShards = getAllowedGatewayEscrowShards(info)
  if (!allowedShards.includes(params.escrowShard)) {
    return {
      compatible: false,
      shardMismatch: true,
      reason: `Active Gateway only allows ExecViaEscrow shard(s) [${allowedShards.join(', ')}] (selected shard #${params.escrowShard}). Re-quoting on an allowed shard or switching Gateways is required before submitting.`,
    }
  }

  const allowedTargets = info.policy?.allowedTargetPrograms
  if (
    params.targetProgramId &&
    Array.isArray(allowedTargets) &&
    allowedTargets.length > 0 &&
    !allowedTargets.includes(params.targetProgramId)
  ) {
    const label = params.targetLabel
      ? `${params.targetLabel} (${shortHash(params.targetProgramId, 6, 4)})`
      : shortHash(params.targetProgramId, 6, 4)
    return {
      compatible: false,
      reason: `Active Gateway policy excludes ${label} from its allowedTargetPrograms allowlist. ${DIRECT_SELF_PAY_FALLBACK_NOTE}`,
    }
  }

  if (params.preInstructions && params.preInstructions.length > 0) {
    const preIxCheck = checkGatewayPreIxCompatibility(info, params.preInstructions)
    if (!preIxCheck.compatible) {
      return {
        compatible: false,
        reason: `${preIxCheck.reason} ${DIRECT_SELF_PAY_FALLBACK_NOTE}`,
      }
    }
  }

  return { compatible: true }
}
