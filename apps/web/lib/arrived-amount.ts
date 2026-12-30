/**
 * Amounts in a success message. A token issuer can take a fee from every transfer, and that fee can change between
 * the preview and the moment the transaction lands. So the wallet names the amount that arrived only when it read it
 * back from Solana. Until then it says what is certain, and that the rest is still being confirmed.
 */

type Format = (atomic: bigint) => string;

const READ_TRIES = 4;
const READ_WAIT_MS = 1_500;

interface TokenBalance {
  owner?: unknown;
  mint?: unknown;
  uiTokenAmount?: { amount?: unknown };
}

/** What `owner` holds of `mint` in a transaction's own list of token balances: 0 without an entry, `null` when unclear. */
function heldIn(balances: unknown, owner: string, mint: string): bigint | null {
  if (!Array.isArray(balances)) return null;
  const own = (balances as TokenBalance[]).filter((b) => b?.owner === owner && b.mint === mint);
  if (own.length === 0) return 0n;
  const amount = own[0].uiTokenAmount?.amount;
  return own.length === 1 && typeof amount === "string" && /^\d+$/.test(amount) ? BigInt(amount) : null;
}

/**
 * What `owner` gained of `mint` in the confirmed transfer of `sent`, or `null`. It is read from the transaction, which
 * records every token balance before and after it, so anything else that reaches the account meanwhile does not count.
 * An RPC server can need a moment until it has a transaction that was just confirmed, and is asked again a few times.
 */
export async function readArrivedAmount(
  rpc: { call<T>(method: string, params: unknown[]): Promise<T> },
  p: { signatures: readonly string[]; owner: string; mint: string; sent: bigint; wait?: (ms: number) => Promise<unknown> },
): Promise<bigint | null> {
  const wait = p.wait ?? ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  // The transfer is in the last transaction, or shortly before it: earlier ones pay for the proof and carry it.
  const signatures = p.signatures.slice(-3).reverse();
  for (let attempt = 0; attempt < READ_TRIES && signatures.length > 0; attempt++) {
    if (attempt > 0) await wait(READ_WAIT_MS);
    for (const signature of signatures) {
      const tx = await rpc
        .call<{ meta?: { err?: unknown; preTokenBalances?: unknown; postTokenBalances?: unknown } | null } | null>("getTransaction", [
          signature,
          { encoding: "base64", commitment: "confirmed", maxSupportedTransactionVersion: 2 },
        ])
        .catch(() => null);
      if (!tx?.meta || tx.meta.err != null) continue;
      const before = heldIn(tx.meta.preTokenBalances, p.owner, p.mint);
      const after = heldIn(tx.meta.postTokenBalances, p.owner, p.mint);
      if (before !== null && after !== null && after > before) return after - before <= p.sent ? after - before : null;
    }
  }
  return null;
}

/** A confirmed deposit. `landed` is its note as read from the pool, or `null` while the wallet has not found it. */
export function shieldMessage(landed: { amount: bigint } | null, format: Format): { title: string; pending: string } {
  if (landed) return { title: `Shielded ${format(landed.amount)}`, pending: "" };
  return {
    title: "Shield confirmed on Solana",
    pending: "The amount that arrived is still being confirmed. Your funds are safe in your Vault. Refresh it to see them before you shield again.",
  };
}

/**
 * A confirmed Card load of `sent`. SOL and classic SPL tokens arrive in full. For a Token-2022 token `arrived` is what
 * was read on the Card, or `null`.
 */
export function cardLoadMessage(
  p: { sent: bigint; isToken2022: boolean; arrived: bigint | null },
  format: Format,
): { title: string; detail: string } {
  const loaded = p.isToken2022 ? p.arrived : p.sent;
  if (loaded === null) {
    return {
      title: "Card load confirmed on Solana",
      detail: `${format(p.sent)} left your Vault for the Card. The amount that arrived, after any issuer fee, is still being confirmed. Your funds are safe. Refresh to see the Card's balance.`,
    };
  }
  const fee = p.sent - loaded;
  return {
    title: `Loaded ${format(loaded)} onto Spending Card`,
    detail:
      fee > 0n
        ? `${format(p.sent)} left your Vault. The token's issuer took ${format(fee)} as its transfer fee.`
        : "Funded from your Shielded Vault. Solana shows the Card and the amount, not which notes paid for it.",
  };
}

/** A confirmed withdrawal: `sent` left the Vault, `expected` is what the recipient `to` gets if the issuer fee did not change. */
export function withdrawalMessage(p: { sent: bigint; expected: bigint; to: string }, format: Format): { title: string; pending: string } {
  if (p.expected === p.sent) return { title: `Withdrawn ${format(p.sent)} to ${p.to}`, pending: "" };
  return {
    title: `Withdrawal of ${format(p.sent)} to ${p.to} confirmed`,
    pending: ` The token's issuer takes a transfer fee from it. The recipient gets about ${format(p.expected)}, which this page has not read back.`,
  };
}
