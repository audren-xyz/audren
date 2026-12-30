import {
  IX_TAG,
  SOLANA_TX_V1_PREFIX,
  SOLANA_TX_V2_PREFIX,
  SPEND_EXT_FLAGS,
  SPEND_FLAGS,
  SUITE_2IN_UNION,
  base58Encode,
  base64ToBytes,
  bytesToHex,
} from "@audren-xyz/sdk";

/**
 * Finds the transaction that made a payment. Whoever sent it names it, and that only says where to look: the transaction
 * is read from Solana through the wallet's own RPC and compared with what this wallet asked for.
 *
 * This tells the RPC which transaction is the user's. So it is asked only about payments nothing else proves.
 */

/** Where a payment out of the pool goes: the Solana address the program pays, and base units. */
export interface Payout {
  to: string;
  amount: string;
}

/** A payment out of the Vault that leaves no note there. A nullifier is used once, so who used it and for what is one question. */
export interface VaultPayment extends Payout {
  nullifiersHex: readonly string[];
}

/** A Card payment. Each `leafIdx` of a Card is used once. */
export interface CardPayment extends Payout {
  cardPda: string;
  leafIdx: number;
}

/** `null` stands for a transaction this wallet signed itself: what it does is known, and only whether it succeeded is not. */
export type PaymentTerms = VaultPayment | CardPayment | null;

type Rpc = { call<T>(method: string, params: unknown[]): Promise<T> };

interface Instruction {
  programId: string;
  accounts: string[];
  data: Uint8Array;
}

/** How many of the last transactions named for a payment count. Those before carry its proof, and the last one that did not fail settles it. */
export const MAX_NAMED = 6;
/** An RPC server can need a moment until it has a transaction that was just confirmed. */
const READ_TRIES = 4;
const READ_WAIT_MS = 1_500;

const u64 = (data: Uint8Array, at: number): string => new DataView(data.buffer, data.byteOffset, data.byteLength).getBigUint64(at, true).toString();

/** The instructions of a Solana transaction of version 1 or 2, which are laid out alike. Throws for any other. */
export function transactionInstructions(wire: Uint8Array): Instruction[] {
  if (wire[0] !== SOLANA_TX_V1_PREFIX && wire[0] !== SOLANA_TX_V2_PREFIX) throw new Error("Not a transaction of version 1 or 2.");
  const view = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  const [instructions, accounts] = [view.getUint8(40), view.getUint8(41)];
  const account = (index: number) => {
    if (index >= accounts) throw new RangeError("The transaction names an account it does not list.");
    return base58Encode(wire.slice(42 + 32 * index, 74 + 32 * index));
  };
  // Each bit of the configuration mask stands for four bytes behind the accounts.
  let header = 42 + 32 * accounts;
  for (let mask = view.getUint32(4, true); mask !== 0; mask &= mask - 1) header += 4;
  let payload = header + 4 * instructions;
  return Array.from({ length: instructions }, () => {
    const programId = account(view.getUint8(header));
    const dataAt = payload + view.getUint8(header + 1);
    const end = dataAt + view.getUint16(header + 2, true);
    if (end > wire.length) throw new RangeError("The transaction is cut off.");
    const read = { programId, accounts: Array.from(wire.subarray(payload, dataAt), account), data: wire.slice(dataAt, end) };
    header += 4;
    payload = end;
    return read;
  });
}

/** Whether `SpendMasp`, or `StartResumableSpend` for two notes, makes exactly this payment: these notes, no new ones, this payout. */
function isVaultPayment({ accounts, data }: Instruction, p: VaultPayment): boolean {
  const start = data[0] === IX_TAG.StartResumableSpend;
  const [, suite, flags, options] = data;
  if ((flags & (SPEND_FLAGS.HAS_CHG | SPEND_FLAGS.HAS_BOB)) !== 0 || (options & SPEND_EXT_FLAGS.HAS_PUB_AMOUNT) === 0) return false;
  const nullifiers = [data.slice(start ? 21 : 6, start ? 53 : 38)];
  let at = start ? 53 : 40;
  if ((options & SPEND_EXT_FLAGS.HAS_TARGET_SEQ) !== 0) at += 4;
  if ((options & SPEND_EXT_FLAGS.HAS_VALID_UNTIL) !== 0) at += 8;
  if (u64(data, at) !== p.amount) return false;
  at += (options & SPEND_EXT_FLAGS.HAS_RELAYER_FEE) !== 0 ? 16 : 8;
  if (suite === SUITE_2IN_UNION) nullifiers.push(data.slice(at, (at += 32)));
  // The first transaction for two notes states the recipient. Otherwise it is an account, behind three more for a token.
  const first = (options & SPEND_EXT_FLAGS.USE_CHECKPOINT) !== 0 ? 9 : 8;
  const paid = start ? base58Encode(data.slice(at, at + 32)) === p.to : [accounts[first], accounts[first + 3]].includes(p.to);
  const spent = nullifiers.map(bytesToHex);
  return paid && spent.length === p.nullifiersHex.length && p.nullifiersHex.every((nf) => spent.includes(nf));
}

/** The recipient of `CardPay` is the third account, behind three more for a token. */
const isCardPayment = ({ accounts, data }: Instruction, p: CardPayment): boolean =>
  data[0] === IX_TAG.CardPay &&
  accounts[1] === p.cardPda &&
  data[2] + data[3] * 256 === p.leafIdx &&
  u64(data, 4) === p.amount &&
  [accounts[2], accounts[5]].includes(p.to);

/**
 * The transaction among `signatures`, in the order they were sent, that made this payment, or `null`: none did, it failed,
 * or the RPC does not have it.
 */
export async function findPaymentTransaction(
  rpc: Rpc,
  programId: string,
  signatures: readonly string[],
  terms: PaymentTerms,
  wait: (ms: number) => Promise<unknown> = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
): Promise<string | null> {
  for (let attempt = 1; ; attempt++) {
    let unread = false;
    /** Transactions that settled a spend of two notes, by the proof state they used up. */
    const settledBy = new Map<string, string>();
    for (const signature of signatures.slice(-MAX_NAMED).reverse()) {
      const tx = await rpc
        .call<{ meta?: { err?: unknown } | null; transaction?: unknown } | null>("getTransaction", [
          signature,
          { encoding: "base64", commitment: "confirmed", maxSupportedTransactionVersion: 2 },
        ])
        .catch(() => null);
      if (!tx?.meta) {
        unread = true;
        continue;
      }
      if (tx.meta.err !== null) continue;
      if (terms === null) return signature;
      try {
        for (const ix of transactionInstructions(base64ToBytes((tx.transaction as [string])[0]))) {
          if (ix.programId !== programId) continue;
          if ("cardPda" in terms) {
            if (isCardPayment(ix, terms)) return signature;
          } else if (ix.data[0] === IX_TAG.FinishResumableSpend) {
            settledBy.set(ix.accounts[4], signature);
          } else if (ix.data[0] === IX_TAG.SpendMasp || ix.data[0] === IX_TAG.StartResumableSpend) {
            // The proof state a first transaction creates is the one its second transaction settles.
            const settled = ix.data[0] === IX_TAG.SpendMasp ? signature : settledBy.get(ix.accounts[5]);
            if (settled && isVaultPayment(ix, terms)) return settled;
          }
        }
      } catch {
        // Not a transaction this wallet could have asked for.
      }
    }
    if (!unread || attempt === READ_TRIES) return null;
    await wait(READ_WAIT_MS);
  }
}
