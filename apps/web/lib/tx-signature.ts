import { base58Encode, type SolanaRpcClient } from "@audren-xyz/sdk";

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
 * Waits until Solana confirms a transaction a browser wallet sent. When it does not in time, the
 * transaction is looked up once more, and what is not known is said: a wallet extension may have sent
 * it with a newer blockhash, so its expiry cannot be told and no advice to send again is given.
 */
export async function confirmSentTransaction(
  rpc: Pick<SolanaRpcClient, "confirmTransaction" | "getSignatureOutcomes">,
  signature: string,
): Promise<void> {
  try {
    await rpc.confirmTransaction(signature, { commitment: "confirmed", timeoutMs: 60_000 });
  } catch (err) {
    const seen = await rpc.getSignatureOutcomes([signature]).then(([s]) => s.outcome, () => "unknown" as const);
    if (seen === "landed") return;
    if (seen === "failed") throw err;
    throw new Error(
      `Solana has not confirmed the transaction (signature ${signature}). It may still have gone through, so check your balance or look the signature up on Solscan before trying again.`,
    );
  }
}
