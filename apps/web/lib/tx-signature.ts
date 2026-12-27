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
    if (seen?.outcome === "failed") throw err;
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
    )) throw error;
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
