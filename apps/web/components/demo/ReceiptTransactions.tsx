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

export function ReceiptTransactions({ signatures, cluster, reported = false, directReturn }: {
  signatures?: readonly string[];
  cluster: ClusterId;
  reported?: boolean;
  directReturn?: DirectReturn | null;
}) {
  if (!signatures?.length) return null;
  // A return is a separate transaction. Never use it as evidence that the payment itself landed.
  const refund = !reported && directReturn?.fundingSignature === signatures[0] ? directReturn : null;
  const transactions = refund ? [...signatures, refund.sweepSignature] : signatures;
  const links = (
    <div style={{ display: "flex", flexWrap: "wrap", gap: 10, marginTop: 6, alignItems: "center" }}>
      {reported && (
        <span style={{ fontSize: 12, color: "var(--ink-secondary)" }}>
          The gateway supplied these signatures. The wallet has not linked them to this payment.
        </span>
      )}
      {transactions.map((sig, index) => (
        <CopyableId
          key={sig}
          value={sig}
          display={sig === refund?.sweepSignature ? `SOL return · ${shortHash(sig, 8, 6)}` : `TX #${index + 1}: ${shortHash(sig, 8, 6)}`}
          href={solscanTxUrl(sig, cluster) ?? undefined}
          copyLabel={sig === refund?.sweepSignature ? "Copy SOL return signature" : `Copy ${reported ? "gateway-reported " : ""}transaction #${index + 1} signature`}
          linkTitle={`Inspect transaction ${sig} on Solscan`}
        />
      ))}
    </div>
  );
  if (transactions.length === 1 && !reported) return links;
  return (
    <>
      {refund && (
        <div style={{ color: "var(--ink-secondary)", marginTop: 4 }}>
          {formatBalance(refund.advance, 9)} SOL advanced · <strong>{formatBalance(refund.returned, 9)} SOL returned</strong>
        </div>
      )}
      <details key={signatures[0]} style={{ marginTop: 6 }}>
        <summary style={{ cursor: "pointer", fontWeight: 500, padding: "6px 0", color: "var(--ink-secondary)" }}>
          {reported ? "Unverified gateway signatures" : "Solana transactions"} ({transactions.length})
        </summary>
        {links}
      </details>
    </>
  );
}
