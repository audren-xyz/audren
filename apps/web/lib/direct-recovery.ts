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
}

export interface PendingDirectBurnerState extends PersistedDirectBurner {
  lamports: bigint | null;
  bufferOpen: boolean | null;
  ticketOpen: boolean | null;
}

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
 * Parses any persisted Direct Self-Pay temporary session record from storage.
 * If a legacy untimestamped entry has neither `fundingSubmittedAtMs` nor `createdAtMs`,
 * stamps `createdAtMs = nowMs` and writes it back so it ALWAYS receives a full 90-second cooldown!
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
    const hasValidCreated = typeof parsed.createdAtMs === "number" && Number.isFinite(parsed.createdAtMs) && parsed.createdAtMs > 0;
    const hasValidSubmitted =
      typeof parsed.fundingSubmittedAtMs === "number" &&
      Number.isFinite(parsed.fundingSubmittedAtMs) &&
      parsed.fundingSubmittedAtMs > 0;
    const createdAtMs = hasValidCreated ? parsed.createdAtMs! : hasValidSubmitted ? parsed.fundingSubmittedAtMs! : nowMs;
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
      ...(typeof parsed.fundingLastValidBlockHeight === "number"
        ? { fundingLastValidBlockHeight: parsed.fundingLastValidBlockHeight }
        : {}),
      ...(hasValidSubmitted ? { fundingSubmittedAtMs: parsed.fundingSubmittedAtMs } : {}),
      createdAtMs,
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
 * Compare-and-swap write: refuses to overwrite a storage slot owned by a DIFFERENT temporary pubkey
 * (prevents a stale tab from clobbering a newer session started in another tab!).
 */
export function saveDirectBurnerIfMatches(
  storage: StorageLike | null | undefined,
  record: PersistedDirectBurner,
): boolean {
  if (!storage) return false;
  const existingRaw = storage.getItem(DIRECT_BURNER_STORAGE_KEY);
  if (existingRaw) {
    try {
      const cur = JSON.parse(existingRaw) as { pubkey?: string };
      if (cur?.pubkey && cur.pubkey !== record.pubkey) {
        return false;
      }
    } catch {
      return false;
    }
  }
  storage.setItem(DIRECT_BURNER_STORAGE_KEY, JSON.stringify(record));
  return true;
}

/**
 * Compare-and-swap delete: ONLY removes `DIRECT_BURNER_STORAGE_KEY` if the currently stored
 * record STILL belongs to `expectedPubkey`. If another tab already started a newer session B,
 * keeps B intact and returns `replacement` so the caller can surface B immediately!
 */
export function removeDirectBurnerIfMatches(
  storage: StorageLike | null | undefined,
  expectedPubkey: string,
  programId: string,
  nowMs = Date.now(),
): { removed: boolean; replacement: PersistedDirectBurner | null } {
  if (!storage) return { removed: false, replacement: null };
  const raw = storage.getItem(DIRECT_BURNER_STORAGE_KEY);
  if (!raw) return { removed: true, replacement: null };
  try {
    const cur = JSON.parse(raw) as { pubkey?: string };
    if (cur?.pubkey && cur.pubkey !== expectedPubkey) {
      return {
        removed: false,
        replacement: loadNormalizedDirectBurner(storage, programId, nowMs),
      };
    }
  } catch {
    return { removed: false, replacement: null };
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
    typeof entry.fundingSubmittedAtMs === "number" && Number.isFinite(entry.fundingSubmittedAtMs) && entry.fundingSubmittedAtMs > 0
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
  | { status: "blockhash_still_valid"; blocksRemaining: number }
  | { status: "cooldown_active"; waitSeconds: number }
  | { status: "still_has_funds"; lamports: bigint; bufferOpen: boolean; ticketOpen: boolean }
  | { status: "rpc_error"; message: string };

/**
 * Safely clears an empty Direct Self-Pay entry:
 * 1. Verifies the storage slot still belongs to `entry.pubkey` (multi-tab CAS check BEFORE RPC)
 * 2. If unconfirmed:
 *    - When `fundingLastValidBlockHeight` and `getBlockHeight` are available, verifies on-chain blockhash expiry (`blockHeight > fundingLastValidBlockHeight`).
 *    - Otherwise enforces a conservative 90-second wall-clock cooldown (never relying on default 0 timestamp!).
 * 3. Performs a fresh live RPC check of balance, buffer, and ticket
 * 4. Performs a second CAS check AFTER RPC so a concurrent second tab's new burner can NEVER be deleted!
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
  if (currentInStorage && currentInStorage.pubkey !== params.entry.pubkey) {
    return { status: "replaced_by_other_tab", replacement: currentInStorage };
  }
  const effectiveEntry = currentInStorage ?? params.entry;
  if (!effectiveEntry.fundingConfirmed) {
    const lvbh = effectiveEntry.fundingLastValidBlockHeight;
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
      const waitMs = remainingUnconfirmedCooldownMs(effectiveEntry, nowMs);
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
  const cas = removeDirectBurnerIfMatches(params.storage, params.entry.pubkey, params.programId, nowMs);
  if (!cas.removed && cas.replacement) {
    return { status: "replaced_by_other_tab", replacement: cas.replacement };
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
