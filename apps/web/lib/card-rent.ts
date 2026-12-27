import { CARD_ACCOUNT_SIZE, CARD_TOMBSTONE_SIZE, type SolanaRpcClient } from "@audren-xyz/sdk";

type Rent = { rent: bigint | null; retainedRent: bigint | null };

/** Coalesce the Card tab's overlapping status refreshes for one RPC client.
 * These amounts are for display. Taps still check current rent on Solana. */
export function cardRentReader(rpc: Pick<SolanaRpcClient, "getMinimumBalanceForRentExemption">, now = Date.now) {
  let latest: { at: number; response: Promise<Rent> } | undefined;
  return () => {
    const at = now();
    if (latest && at >= latest.at && at - latest.at < 30_000) return latest.response;
    const response = Promise.all([
      rpc.getMinimumBalanceForRentExemption(CARD_ACCOUNT_SIZE).catch(() => null),
      rpc.getMinimumBalanceForRentExemption(CARD_TOMBSTONE_SIZE).catch(() => null),
    ]).then(([rent, retainedRent]) => {
      if ((rent === null || retainedRent === null) && latest?.response === response) latest = undefined;
      return { rent, retainedRent };
    });
    latest = { at, response };
    return response;
  };
}
