import { base58Decode, base58Encode, type SolanaRpcClient } from "@audren-xyz/sdk";

const SIGNATURE_BYTES = 64;
const TRANSACTION_V1_PREFIX = 0x81;

/**
 * The transaction's own signature (the fee payer's, which is the transaction id), read from the signed
 * wire bytes. Used as `expectedSignature` on broadcast so the id the wallet tracks is the one it can see
 * in the bytes it sends, never a string an RPC returns.
 *
 * - Legacy and v0: a one-byte signature count (1..127), then the signatures; the first is the id.
 * - Transaction v1 (`0x81`): the message first (its second byte is the signature count), then the
 *   signatures at the end; the first of those is the id.
 *
 * Returns `null` for bytes that have neither layout or whose signature is still the all-zero placeholder.
 */
export function signatureFromSignedWire(wire: Uint8Array): string | null {
  if (!(wire instanceof Uint8Array) || wire.length < 1 + SIGNATURE_BYTES) return null;
  let start: number;
  if (wire[0] === TRANSACTION_V1_PREFIX) {
    const count = wire[1];
    if (count < 1 || count > 12 || wire.length <= 4 + count * SIGNATURE_BYTES) return null;
    start = wire.length - count * SIGNATURE_BYTES;
  } else {
    const count = wire[0];
    if (count < 1 || count > 127 || wire.length <= 1 + count * SIGNATURE_BYTES) return null;
    start = 1;
  }
  const signature = wire.subarray(start, start + SIGNATURE_BYTES);
  if (signature.every((b) => b === 0)) return null;
  return base58Encode(signature);
}

/**
 * Whether signed wire bytes still use the blockhash they were built with. A wallet may put in a newer one while it
 * signs, and then the transaction can land later than the last valid block height that came with the old one.
 */
export function wireUsesBlockhash(wire: Uint8Array, blockhash: string): boolean {
  const hash = base58Decode(blockhash);
  for (let at = 0; at + hash.length <= wire.length; at++) {
    if (hash.every((b, i) => wire[at + i] === b)) return true;
  }
  return false;
}

/** Solana accepts a transaction for 150 blocks, never under 40 s. An approval given sooner needs no look at the chain. */
const APPROVED_SOON_MS = 40_000;
const APPROVAL_ASKS = 3;
/** About a minute: what a second approval and the transactions after it need before the payment's own deadline. */
const DEADLINE_MARGIN_SLOTS = 150n;

export class ApprovedTooLateError extends Error {
  /** Like a declined request: nothing signed was sent. */
  readonly __audrenWalletPromptRejected = true;
  constructor() {
    super("The approval in your wallet came too late. Solana accepts a transaction for about a minute after it was prepared. This transaction was not sent. Unlock your wallet, start again and approve within a minute.");
  }
}

/**
 * Has the wallet sign a transaction, and asks again with a fresh blockhash when the approval came after the
 * transaction had expired, for example because the wallet had to be unlocked first. Runs before anything is sent, so
 * no approval but the returned one can ever land. It does not ask again when `validUntilSlot`, the last slot in which
 * what the transaction starts can still settle, is too close: a new proof or signature is needed then.
 */
export async function signInTime<T extends { blockhash: string; lastValidBlockHeight: number }>(
  rpc: Pick<SolanaRpcClient, "getBlockHeight" | "getSlot">,
  prepare: () => Promise<T>,
  sign: (prepared: T) => Promise<Uint8Array>,
  onAskAgain: () => void,
  validUntilSlot?: bigint,
  now: () => number = Date.now,
): Promise<{ prepared: T; signed: Uint8Array }> {
  for (let ask = 1; ; ask++) {
    const startedAt = now();
    const prepared = await prepare();
    const signed = await sign(prepared);
    if (now() - startedAt < APPROVED_SOON_MS || !wireUsesBlockhash(signed, prepared.blockhash)) return { prepared, signed };
    // Without an answer the transaction is sent as it is: Solana refuses it if it did expire.
    const height = await rpc.getBlockHeight("confirmed").catch(() => null);
    if (height === null || height <= prepared.lastValidBlockHeight) return { prepared, signed };
    const lastSlot = validUntilSlot === undefined ? null : validUntilSlot - DEADLINE_MARGIN_SLOTS;
    if (ask === APPROVAL_ASKS || (lastSlot !== null && BigInt(await rpc.getSlot("confirmed")) > lastSlot)) throw new ApprovedTooLateError();
    onAskAgain();
  }
}

/**
 * Wallet extensions such as Phantom add checks to a transaction they sign (the Lighthouse program): it goes through only
 * while the accounts they showed the user are as they were. A payment that arrives in those seconds stops it. 6402
 * (0x1902) is that program's "assertion failed"; none of the programs in this wallet's own transactions uses the code.
 */
function plainWalletCheck(err: unknown): unknown {
  if (!(err instanceof Error) || !/"Custom":6402\b|custom program error: 0x1902\b/.test(err.message)) return err;
  return new Error(
    "Your wallet's own safety check stopped this transaction, because one of your balances changed after the wallet had shown it to you, for example through an incoming payment. No funds moved, and at most the network fee was charged. Start again.",
    { cause: err },
  );
}

/**
 * Waits until Solana confirms a transaction a browser wallet sent, and returns the slot it landed in when
 * Solana names it. When it is not confirmed in time, the transaction is looked up once more, and what is
 * not known is said: a wallet extension may have sent it with a newer blockhash, so its expiry cannot be
 * told and no advice to send again is given.
 */
export async function confirmSentTransaction(
  rpc: Pick<SolanaRpcClient, "confirmTransaction" | "getSignatureOutcomes">,
  signature: string,
): Promise<{ slot?: number }> {
  try {
    return await rpc.confirmTransaction(signature, { commitment: "confirmed", timeoutMs: 60_000 });
  } catch (err) {
    const seen = await rpc.getSignatureOutcomes([signature]).then(([s]) => s, () => null);
    if (seen?.outcome === "landed") return { slot: seen.slot };
    if (seen?.outcome === "failed") throw plainWalletCheck(err);
    throw new Error(
      `Solana has not confirmed the transaction (signature ${signature}). It may still have gone through, so check your balance or look the signature up on Solscan before trying again.`,
    );
  }
}

/**
 * A lost RPC reply can follow a successful send. The caller still checks the
 * locally signed transaction with confirmSentTransaction, without sending a
 * second payment or rebroadcasting bytes the endpoint did not acknowledge.
 */
export async function sendSignedWalletTransaction(
  rpc: Pick<SolanaRpcClient, "sendRawTransaction">,
  wire: Uint8Array,
  signature: string,
): Promise<{ acknowledged: boolean }> {
  try {
    await rpc.sendRawTransaction(wire, { expectedSignature: signature });
    return { acknowledged: true };
  } catch (error) {
    // The SDK rejects invalid input locally. Simulation and bad-parameter
    // refusals come before forwarding the transaction.
    if (error instanceof RangeError || (
      error instanceof Error && /^Solana RPC sendTransaction error \(-32(?:002|602)\):/.test(error.message)
    )) throw plainWalletCheck(error);
    return { acknowledged: false };
  }
}

/** A confirmed reclaim remains final even if the separate replacement step is interrupted. */
export async function replaceCardInTwoSteps(
  reclaim: () => Promise<string>,
  replace: () => Promise<string>,
): Promise<{ complete: true; signatures: string[] } | { complete: false; signatures: string[]; cause: unknown }> {
  const reclaimed = await reclaim();
  try {
    const replacement = await replace();
    return { complete: true, signatures: [reclaimed, replacement] };
  } catch (cause) {
    return { complete: false, signatures: [reclaimed], cause };
  }
}
