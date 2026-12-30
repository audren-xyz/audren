import { solscanTxUrl } from "@/lib/explorer";
import { shortHash } from "@/lib/protocol";
import { formatBalance } from "@/lib/wallet-input";
import { CopyableId } from "../CopyableId";
import type { ClusterId } from "./demo-types";

export type DirectReturn = {
  fundingSignature: string;
  advance: bigint;
  returned: bigint;
  sweepSignature: string;
};

const LINKS_STYLE = { display: "flex", flexWrap: "wrap", gap: 10, marginTop: 6, alignItems: "center" } as const;

export function ReceiptTransactions({ signatures, namedByGateway, cluster, directReturn }: {
  /** Transactions of this payment. */
  signatures: readonly string[];
  /** The one a gateway names. The wallet has not read it: that would tell the RPC which payment is the user's. */
  namedByGateway?: string;
  cluster: ClusterId;
  directReturn?: DirectReturn | null;
}) {
  if (namedByGateway) {
    return (
      <div style={LINKS_STYLE}>
        <span style={{ fontSize: 12, color: "var(--ink-secondary)" }}>Transaction, as named by the gateway:</span>
        <CopyableId
          value={namedByGateway}
          display={shortHash(namedByGateway, 8, 6)}
          href={solscanTxUrl(namedByGateway, cluster) ?? undefined}
          copyLabel="Copy the transaction signature the gateway named"
          linkTitle={`Inspect transaction ${namedByGateway} on Solscan`}
        />
      </div>
    );
  }
  if (signatures.length === 0) return null;
  // A return is a separate transaction. Never use it as evidence that the payment itself landed.
  const refund = directReturn?.fundingSignature === signatures[0] ? directReturn : null;
  const transactions = refund ? [...signatures, refund.sweepSignature] : signatures;
  const links = (
    <div style={LINKS_STYLE}>
      {transactions.map((sig, index) => (
        <CopyableId
          key={sig}
          value={sig}
          display={sig === refund?.sweepSignature ? `SOL return · ${shortHash(sig, 8, 6)}` : `TX #${index + 1}: ${shortHash(sig, 8, 6)}`}
          href={solscanTxUrl(sig, cluster) ?? undefined}
          copyLabel={sig === refund?.sweepSignature ? "Copy SOL return signature" : `Copy transaction #${index + 1} signature`}
          linkTitle={`Inspect transaction ${sig} on Solscan`}
        />
      ))}
    </div>
  );
  if (transactions.length === 1) return links;
  return (
    <>
      {refund && (
        <div style={{ color: "var(--ink-secondary)", marginTop: 4 }}>
          {formatBalance(refund.advance, 9)} SOL advanced · <strong>{formatBalance(refund.returned, 9)} SOL returned</strong>
        </div>
      )}
      <details key={signatures[0]} style={{ marginTop: 6 }}>
        <summary style={{ cursor: "pointer", fontWeight: 500, padding: "6px 0", color: "var(--ink-secondary)" }}>
          Solana transactions ({transactions.length})
        </summary>
        {links}
      </details>
    </>
  );
}
