import {
  createCloseProofBufIx,
  createCloseTicketIx,
  buildSystemTransferIx,
  deriveAddressWithSeed,
  type Ed25519Signer,
  type SolanaRpcClient,
} from "@audren-xyz/sdk";

export const DIRECT_BURNER_STORAGE_KEY = "audren_demo_direct_burner_v1";
export const DIRECT_BURNER_COOLDOWN_MS = 90_000;

export type DirectClusterId = "mainnet-beta" | "devnet";

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface PersistedDirectBurner {
  secretHex: string;
  pubkey: string;
  owner: string;
  cluster: DirectClusterId;
  bufferAddress: string;
  ticketAddress?: string;
  fundingSubmitted: boolean;
  fundingConfirmed: boolean;
  fundingSignature?: string;
  fundingLastValidBlockHeight?: number;
  fundingSubmittedAtMs?: number;
  createdAtMs: number;
  /** Monotonic state revision incremented on every write so same-pubkey funding transitions are atomic across tabs. */
  revision: number;
}

export interface PendingDirectBurnerState extends PersistedDirectBurner {
  lamports: bigint | null;
  bufferOpen: boolean | null;
  ticketOpen: boolean | null;
}

export type BurnerSnapshotKey = Pick<
  PersistedDirectBurner,
  | "pubkey"
  | "revision"
  | "fundingSubmitted"
  | "fundingConfirmed"
  | "fundingSignature"
  | "fundingLastValidBlockHeight"
  | "bufferAddress"
  | "ticketAddress"
>;

/**
 * Matches ONLY explicit wallet-prompt user cancellation errors.
 * NEVER call this on RPC broadcast (`sendRawTransaction`) or confirmation (`confirmTransaction`) errors —
 * ONLY call it inside the immediate `catch` around `signAndSendTransaction` BEFORE any signature is returned!
 */
export function isWalletPromptUserRejection(err: unknown): boolean {
  if (err !== null && typeof err === "object" && "code" in err && (err as { code?: unknown }).code === 4001) {
    return true;
  }
  const msg = err instanceof Error ? err.message : String(err ?? "");
  return /user rejected|rejected the request|user denied|user cancelled|user canceled/i.test(msg);
}

/**
 * Exact full-state comparison across pubkey, revision, funding submission/signature/blockheight,
 * and open account addresses so even a same-pubkey revision advance cannot be clobbered or deleted.
 */
export function sameBurnerSnapshot(a: BurnerSnapshotKey, b: BurnerSnapshotKey): boolean {
  return (
    a.pubkey === b.pubkey &&
    a.revision === b.revision &&
    a.fundingSubmitted === b.fundingSubmitted &&
    a.fundingConfirmed === b.fundingConfirmed &&
    (a.fundingSignature ?? "") === (b.fundingSignature ?? "") &&
    (a.fundingLastValidBlockHeight ?? 0) === (b.fundingLastValidBlockHeight ?? 0) &&
    (a.bufferAddress ?? "") === (b.bufferAddress ?? "") &&
    (a.ticketAddress ?? "") === (b.ticketAddress ?? "")
  );
}

/**
 * Parses any persisted Direct Self-Pay temporary session record from storage.
 * If a legacy untimestamped entry has neither `fundingSubmittedAtMs` nor `createdAtMs`,
 * stamps `createdAtMs = nowMs` (and `revision = 1`) and writes it back immediately so it ALWAYS receives a full 90-second cooldown!
 */
export function loadNormalizedDirectBurner(
  storage: StorageLike | null | undefined,
  programId: string,
  nowMs = Date.now(),
): PersistedDirectBurner | null {
  if (!storage) return null;
  const raw = storage.getItem(DIRECT_BURNER_STORAGE_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<PersistedDirectBurner> | null;
    if (!parsed?.secretHex || !parsed.pubkey || !parsed.owner) return null;
    const hasValidCreated =
      typeof parsed.createdAtMs === "number" && Number.isFinite(parsed.createdAtMs) && parsed.createdAtMs > 0;
    const hasValidSubmitted =
      typeof parsed.fundingSubmittedAtMs === "number" &&
      Number.isFinite(parsed.fundingSubmittedAtMs) &&
      parsed.fundingSubmittedAtMs > 0;
    const hasValidRevision =
      typeof parsed.revision === "number" && Number.isInteger(parsed.revision) && parsed.revision >= 1;
    const createdAtMs = hasValidCreated ? parsed.createdAtMs! : hasValidSubmitted ? parsed.fundingSubmittedAtMs! : nowMs;
    const revision = hasValidRevision ? parsed.revision! : 1;
    const normalized: PersistedDirectBurner = {
      secretHex: parsed.secretHex,
      pubkey: parsed.pubkey,
      owner: parsed.owner,
      cluster: parsed.cluster === "devnet" ? "devnet" : "mainnet-beta",
      bufferAddress: parsed.bufferAddress || deriveAddressWithSeed(parsed.pubkey, "aud_sp_0", programId),
      ...(parsed.ticketAddress ? { ticketAddress: parsed.ticketAddress } : {}),
      fundingSubmitted: parsed.fundingSubmitted ?? true,
      fundingConfirmed: parsed.fundingConfirmed ?? false,
      ...(parsed.fundingSignature ? { fundingSignature: parsed.fundingSignature } : {}),
      ...(typeof parsed.fundingLastValidBlockHeight === "number" &&
      Number.isFinite(parsed.fundingLastValidBlockHeight) &&
      parsed.fundingLastValidBlockHeight > 0
        ? { fundingLastValidBlockHeight: parsed.fundingLastValidBlockHeight }
        : {}),
      ...(hasValidSubmitted ? { fundingSubmittedAtMs: parsed.fundingSubmittedAtMs } : {}),
      createdAtMs,
      revision,
    };
    if (!hasValidCreated && !hasValidSubmitted) {
      // Persist conservative timestamp immediately so reloads cannot bypass the 90s cooldown!
      storage.setItem(DIRECT_BURNER_STORAGE_KEY, JSON.stringify(normalized));
    }
    return normalized;
  } catch {
    return null;
  }
}

/**
 * Atomic creation of a brand-new Direct Self-Pay session slot.
 * Succeeds ONLY when storage is currently empty (`null`). Writes `revision: 1`.
 */
export function createDirectBurnerRecord(
  storage: StorageLike | null | undefined,
  record: Omit<PersistedDirectBurner, "revision">,
  programId: string,
  nowMs = Date.now(),
): { ok: true; saved: PersistedDirectBurner } | { ok: false; existing: PersistedDirectBurner | null } {
  if (!storage) return { ok: false, existing: null };
  const existingRaw = storage.getItem(DIRECT_BURNER_STORAGE_KEY);
  if (existingRaw !== null) {
    return { ok: false, existing: loadNormalizedDirectBurner(storage, programId, nowMs) };
  }
  const saved: PersistedDirectBurner = { ...record, revision: 1 };
  storage.setItem(DIRECT_BURNER_STORAGE_KEY, JSON.stringify(saved));
  return { ok: true, saved };
}

/**
 * Strict pre-broadcast CAS transition: MUST be called BEFORE `sendRawTransaction` or `signAndSendTransaction`!
 * Fails closed (`ok: false`) if another tab cleared the entry, replaced it with a newer session B,
 * or modified the revision — guaranteeing ZERO SOL is ever broadcast without a persisted recovery key!
 */
export function advanceDirectBurnerPreBroadcast(
  storage: StorageLike | null | undefined,
  expected: BurnerSnapshotKey,
  patch: Pick<PersistedDirectBurner, "fundingSubmitted" | "fundingSubmittedAtMs" | "fundingLastValidBlockHeight">,
  programId: string,
  nowMs = Date.now(),
):
  | { ok: true; saved: PersistedDirectBurner }
  | { ok: false; reason: "cleared_by_other_tab" | "replaced_by_other_tab" | "revision_mismatch"; existing: PersistedDirectBurner | null } {
  if (!storage) return { ok: false, reason: "cleared_by_other_tab", existing: null };
  const cur = loadNormalizedDirectBurner(storage, programId, nowMs);
  if (!cur) {
    return { ok: false, reason: "cleared_by_other_tab", existing: null };
  }
  if (cur.pubkey !== expected.pubkey) {
    return { ok: false, reason: "replaced_by_other_tab", existing: cur };
  }
  if (!sameBurnerSnapshot(cur, expected)) {
    return { ok: false, reason: "revision_mismatch", existing: cur };
  }
  const saved: PersistedDirectBurner = {
    ...cur,
    fundingSubmitted: true,
    fundingSubmittedAtMs: patch.fundingSubmittedAtMs ?? cur.fundingSubmittedAtMs ?? nowMs,
    ...(typeof patch.fundingLastValidBlockHeight === "number" &&
    Number.isFinite(patch.fundingLastValidBlockHeight) &&
    patch.fundingLastValidBlockHeight > 0
      ? { fundingLastValidBlockHeight: patch.fundingLastValidBlockHeight }
      : {}),
    revision: cur.revision + 1,
  };
  storage.setItem(DIRECT_BURNER_STORAGE_KEY, JSON.stringify(saved));
  return { ok: true, saved };
}

/**
 * Monotonic post-broadcast state merge (`onSignature`, `fundingConfirmed`, `onBufferAllocated`, `onTicketMinted`).
 * Refuses to clobber a different pubkey `B`, and always bumps `revision` monotonically so any concurrent
 * stale empty-check on the SAME pubkey sees the newer revision and refuses to delete the key!
 */
export function mergeDirectBurnerPostBroadcast(
  storage: StorageLike | null | undefined,
  record: PersistedDirectBurner,
  programId: string,
  nowMs = Date.now(),
): { ok: true; saved: PersistedDirectBurner } | { ok: false; existing: PersistedDirectBurner | null } {
  if (!storage) return { ok: false, existing: null };
  const cur = loadNormalizedDirectBurner(storage, programId, nowMs);
  if (cur && cur.pubkey !== record.pubkey) {
    return { ok: false, existing: cur };
  }
  const nextRevision = Math.max(cur?.revision ?? 0, record.revision) + 1;
  const saved: PersistedDirectBurner = {
    secretHex: record.secretHex,
    pubkey: record.pubkey,
    owner: record.owner,
    cluster: record.cluster,
    bufferAddress: record.bufferAddress || cur?.bufferAddress || deriveAddressWithSeed(record.pubkey, "aud_sp_0", programId),
    ...(record.ticketAddress || cur?.ticketAddress ? { ticketAddress: record.ticketAddress || cur?.ticketAddress } : {}),
    fundingSubmitted: Boolean(cur?.fundingSubmitted || record.fundingSubmitted),
    fundingConfirmed: Boolean(cur?.fundingConfirmed || record.fundingConfirmed),
    ...(record.fundingSignature || cur?.fundingSignature
      ? { fundingSignature: record.fundingSignature || cur?.fundingSignature }
      : {}),
    ...(typeof (record.fundingLastValidBlockHeight ?? cur?.fundingLastValidBlockHeight) === "number"
      ? { fundingLastValidBlockHeight: record.fundingLastValidBlockHeight ?? cur?.fundingLastValidBlockHeight }
      : {}),
    ...(typeof (record.fundingSubmittedAtMs ?? cur?.fundingSubmittedAtMs) === "number"
      ? { fundingSubmittedAtMs: record.fundingSubmittedAtMs ?? cur?.fundingSubmittedAtMs }
      : {}),
    createdAtMs: cur ? Math.min(cur.createdAtMs, record.createdAtMs) : record.createdAtMs,
    revision: nextRevision,
  };
  storage.setItem(DIRECT_BURNER_STORAGE_KEY, JSON.stringify(saved));
  return { ok: true, saved };
}

/**
 * Full-revision compare-and-swap delete: ONLY removes `DIRECT_BURNER_STORAGE_KEY` if the stored record
 * STILL matches the exact `pubkey`, `revision`, funding flags/signature/blockheight, and account addresses
 * inspected before RPC! Protects against BOTH a different pubkey `B` AND a same-pubkey funding update!
 */
export function removeDirectBurnerIfMatches(
  storage: StorageLike | null | undefined,
  expected: BurnerSnapshotKey,
  programId: string,
  nowMs = Date.now(),
): { removed: boolean; replacement: PersistedDirectBurner | null } {
  if (!storage) return { removed: false, replacement: null };
  const raw = storage.getItem(DIRECT_BURNER_STORAGE_KEY);
  if (!raw) return { removed: true, replacement: null };
  const cur = loadNormalizedDirectBurner(storage, programId, nowMs);
  if (!cur) {
    // Keep malformed/unparseable record intact rather than silently discarding unknown recovery material
    return { removed: false, replacement: null };
  }
  if (!sameBurnerSnapshot(cur, expected)) {
    return {
      removed: false,
      replacement: cur,
    };
  }
  storage.removeItem(DIRECT_BURNER_STORAGE_KEY);
  return { removed: true, replacement: null };
}

/**
 * Only auto-clear during background sync when funding was CONFIRMED AND live RPC verified
 * balance <= 5,000 lamports AND both proof buffer and ticket accounts do not exist.
 */
export function canAutoClearOnSync(
  entry: Pick<PersistedDirectBurner, "fundingConfirmed">,
  live: { lamports: bigint | null; bufferOpen: boolean | null; ticketOpen: boolean | null },
): boolean {
  return (
    entry.fundingConfirmed === true &&
    live.lamports !== null &&
    live.lamports <= 5_000n &&
    live.bufferOpen === false &&
    live.ticketOpen === false
  );
}

/**
 * Returns remaining milliseconds before an unconfirmed Direct Self-Pay recovery entry may be cleared.
 */
export function remainingUnconfirmedCooldownMs(
  entry: Pick<PersistedDirectBurner, "fundingConfirmed" | "fundingSubmittedAtMs" | "createdAtMs">,
  nowMs = Date.now(),
): number {
  if (entry.fundingConfirmed) return 0;
  const refMs =
    typeof entry.fundingSubmittedAtMs === "number" &&
    Number.isFinite(entry.fundingSubmittedAtMs) &&
    entry.fundingSubmittedAtMs > 0
      ? entry.fundingSubmittedAtMs
      : typeof entry.createdAtMs === "number" && Number.isFinite(entry.createdAtMs) && entry.createdAtMs > 0
        ? entry.createdAtMs
        : nowMs;
  const elapsed = nowMs - refMs;
  return elapsed >= DIRECT_BURNER_COOLDOWN_MS ? 0 : DIRECT_BURNER_COOLDOWN_MS - elapsed;
}

export type ClearEmptyOutcome =
  | { status: "cleared" }
  | { status: "replaced_by_other_tab"; replacement: PersistedDirectBurner }
  | { status: "updated_by_other_tab"; replacement: PersistedDirectBurner }
  | { status: "blockhash_still_valid"; blocksRemaining: number }
  | { status: "cooldown_active"; waitSeconds: number }
  | { status: "still_has_funds"; lamports: bigint; bufferOpen: boolean; ticketOpen: boolean }
  | { status: "rpc_error"; message: string };

/**
 * Safely clears an empty Direct Self-Pay entry:
 * 1. Reads the latest persisted snapshot BEFORE RPC (re-checking funding & expiry against the latest revision!).
 * 2. If another tab started a different pubkey `B`, returns `replaced_by_other_tab` immediately.
 * 3. If unconfirmed:
 *    - When `fundingLastValidBlockHeight` and `getBlockHeight` are available, verifies on-chain blockhash expiry (`blockHeight > fundingLastValidBlockHeight`).
 *    - Otherwise enforces a conservative 90-second wall-clock cooldown (never relying on default 0 timestamp!).
 * 4. Performs a fresh live RPC check of balance, buffer, and ticket.
 * 5. Performs a FULL-REVISION CAS delete AFTER RPC (`sameBurnerSnapshot`) so neither a different pubkey `B`
 *    NOR a same-pubkey funding update (e.g., signing tab saving signature & lastValidBlockHeight mid-RPC!) can EVER be deleted!
 */
export async function safelyClearEmptyDirectBurner(params: {
  entry: PersistedDirectBurner;
  storage: StorageLike | null | undefined;
  programId: string;
  checkLive: () => Promise<{ lamports: bigint; bufferOpen: boolean; ticketOpen: boolean }>;
  getBlockHeight?: () => Promise<number>;
  nowMs?: number;
}): Promise<ClearEmptyOutcome> {
  const nowMs = params.nowMs ?? Date.now();
  const currentInStorage = loadNormalizedDirectBurner(params.storage, params.programId, nowMs);
  if (!currentInStorage) {
    return { status: "cleared" };
  }
  if (currentInStorage.pubkey !== params.entry.pubkey) {
    return { status: "replaced_by_other_tab", replacement: currentInStorage };
  }
  const snapshot = currentInStorage;
  if (!snapshot.fundingConfirmed) {
    const lvbh = snapshot.fundingLastValidBlockHeight;
    if (typeof lvbh === "number" && Number.isFinite(lvbh) && lvbh > 0 && params.getBlockHeight) {
      let curHeight: number;
      try {
        curHeight = await params.getBlockHeight();
      } catch (err) {
        return { status: "rpc_error", message: err instanceof Error ? err.message : String(err) };
      }
      if (curHeight <= lvbh) {
        return { status: "blockhash_still_valid", blocksRemaining: Math.max(1, lvbh - curHeight + 1) };
      }
    } else {
      const waitMs = remainingUnconfirmedCooldownMs(snapshot, nowMs);
      if (waitMs > 0) {
        return { status: "cooldown_active", waitSeconds: Math.max(1, Math.ceil(waitMs / 1000)) };
      }
    }
  }
  let live: { lamports: bigint; bufferOpen: boolean; ticketOpen: boolean };
  try {
    live = await params.checkLive();
  } catch (err) {
    return { status: "rpc_error", message: err instanceof Error ? err.message : String(err) };
  }
  if (live.lamports > 5_000n || live.bufferOpen || live.ticketOpen) {
    return {
      status: "still_has_funds",
      lamports: live.lamports,
      bufferOpen: live.bufferOpen,
      ticketOpen: live.ticketOpen,
    };
  }
  const cas = removeDirectBurnerIfMatches(params.storage, snapshot, params.programId, nowMs);
  if (!cas.removed && cas.replacement) {
    if (cas.replacement.pubkey !== snapshot.pubkey) {
      return { status: "replaced_by_other_tab", replacement: cas.replacement };
    }
    return { status: "updated_by_other_tab", replacement: cas.replacement };
  }
  return { status: "cleared" };
}

export async function reclaimDirectBurnerOnChain(params: {
  rpc: SolanaRpcClient;
  burnerSigner: Ed25519Signer;
  dst: string;
  bufferAddress: string;
  ticketAddress?: string;
  programId: string;
}): Promise<{
  sweptLamports: bigint;
  closedBuffer: boolean;
  closedTicket: boolean;
  remainingLamports: bigint;
  bufferOpen: boolean;
  ticketOpen: boolean;
}> {
  const { rpc, burnerSigner, dst, bufferAddress, ticketAddress, programId: pid } = params;
  let closedBuffer = false;
  let closedTicket = false;
  let sweptLamports = 0n;

  const bufInfo = await rpc.getAccountInfo(bufferAddress, "confirmed");
  if (bufInfo !== null && bufInfo.owner === pid) {
    const preBal = await rpc.getBalance(burnerSigner.publicKey, "confirmed");
    if (preBal < 6_000n) {
      throw new Error(
        `Temporary session key ${burnerSigner.publicKey} has 0 SOL to pay the ~0.00001 SOL transaction fee needed to close its open 36 KB proof buffer (~0.0932 SOL refundable rent). Send 0.001 SOL to ${burnerSigner.publicKey}, then click "Recover SOL & close buffer" to reclaim the full ~0.094 SOL.`,
      );
    }
    await rpc.sendAndConfirmV1({
      feePayer: burnerSigner,
      instructions: [createCloseProofBufIx(burnerSigner.publicKey, bufferAddress, pid)],
      config: { computeUnitLimit: 30_000, priorityFeeLamports: 1_000n },
    });
    closedBuffer = true;
  }

  if (ticketAddress) {
    const tktInfo = await rpc.getAccountInfo(ticketAddress, "confirmed");
    if (tktInfo !== null && tktInfo.owner === pid) {
      const preTktBal = await rpc.getBalance(burnerSigner.publicKey, "confirmed");
      if (preTktBal < 6_000n) {
        throw new Error(
          `Temporary session key ${burnerSigner.publicKey} needs ~0.00001 SOL to close its open verification ticket. Send 0.001 SOL to ${burnerSigner.publicKey} and retry recovery.`,
        );
      }
      await rpc.sendAndConfirmV1({
        feePayer: burnerSigner,
        instructions: [createCloseTicketIx(burnerSigner.publicKey, ticketAddress, burnerSigner.publicKey, pid)],
        config: { computeUnitLimit: 30_000, priorityFeeLamports: 1_000n },
      });
      closedTicket = true;
    }
  }

  const rem = await rpc.getBalance(burnerSigner.publicKey, "confirmed");
  if (rem > 5_000n) {
    await rpc.sendAndConfirmLegacy({
      feePayer: burnerSigner,
      instructions: [
        buildSystemTransferIx({ from: burnerSigner.publicKey, to: dst, lamports: rem - 5_000n }),
      ],
    });
    sweptLamports = rem - 5_000n;
  }

  const [afterBuf, afterTkt, afterBal] = await Promise.all([
    rpc.getAccountInfo(bufferAddress, "confirmed"),
    ticketAddress ? rpc.getAccountInfo(ticketAddress, "confirmed") : Promise.resolve(null),
    rpc.getBalance(burnerSigner.publicKey, "confirmed"),
  ]);
  return {
    sweptLamports,
    closedBuffer,
    closedTicket,
    remainingLamports: afterBal,
    bufferOpen: afterBuf !== null,
    ticketOpen: afterTkt !== null,
  };
}
