import { useEffect, useState } from "react";
import type { SolanaRpcClient } from "@audren-xyz/sdk";
import { type cardIssuerEstimate, tokenSetupRent, DIRECT_TOKEN_TAP, directFundingShortfall, directProofAdvance, formatBalance } from "@/lib/wallet-input";

export function CardIssuerFee({ estimate, decimals, symbol, destination }: {
  estimate: ReturnType<typeof cardIssuerEstimate>;
  decimals: number;
  symbol: string;
  destination: "Card" | "Recipient" | "Vault";
}) {
  if (!estimate || estimate.error) return null;
  return (
    <span className="direct-cost" role="status">
      Issuer fee ({(estimate.bps / 100).toFixed(2)}%) {formatBalance(estimate.fee, decimals)} {symbol}.{" "}
      <strong>Estimated {destination === "Recipient" ? "recipient" : destination} credit {formatBalance(estimate.net, decimals)} {symbol}</strong>
    </span>
  );
}

export function DirectAdvance({
  notes, publicSol, tap,
}: {
  notes?: number;
  publicSol: bigint | null;
  tap?: "sol" | "token";
}) {
  if (tap === "sol") return <span className="direct-cost">Your public wallet pays the Solana network fee for this tap.</span>;
  const minimum = tap ? DIRECT_TOKEN_TAP.existing : directProofAdvance(notes === 2);
  const shortfall = directFundingShortfall(minimum, publicSol);
  return (
    <span className="direct-cost">
      {shortfall ? shortfall.reason
        : <>Your public wallet temporarily advances at least <strong>{formatBalance(minimum, 9)} SOL</strong>.</>}
      {tap ? <> A new recipient account needs a {formatBalance(DIRECT_TOKEN_TAP.create, 9)} SOL advance.</>
        : !notes ? <> Two notes need a {formatBalance(directProofAdvance(true), 9)} SOL advance.</> : null}
      {" "}Unused SOL returns after network fees and any new account rent.
      {shortfall && <span role="status">{shortfall.action}</span>}
    </span>
  );
}

export function FeeQuoteIssue({
  error, retry, onDirect, disabled, retryLabel = "Retry fee",
}: {
  error: string;
  retry: () => void;
  onDirect?: () => void;
  disabled: boolean;
  retryLabel?: string;
}) {
  return (
    <div className="fee-quote-issue" role="alert">
      {error}
      <div>
        <button type="button" className="wallet-text-action" disabled={disabled} onClick={retry}>{retryLabel}</button>
        {onDirect && (
          <button type="button" className="wallet-text-action" disabled={disabled} onClick={onDirect}>
            Use Direct Self-Pay
          </button>
        )}
      </div>
    </div>
  );
}

/** The only queries here are for account sizes. They never name the selected token. */
export function ShieldSetupRent({
  rpc, hasTransferFee, publicSol,
}: {
  rpc: SolanaRpcClient;
  hasTransferFee: boolean;
  publicSol: bigint | null;
}) {
  const [rent, setRent] = useState<bigint | null | undefined>();
  useEffect(() => {
    let cancelled = false;
    void tokenSetupRent(rpc, hasTransferFee).then(
      (amount) => { if (!cancelled) setRent(amount); },
      () => { if (!cancelled) setRent(null); },
    );
    return () => { cancelled = true; };
  }, [rpc, hasTransferFee]);
  return (
    <div className="direct-cost" role="status">
      <strong>First deposit for this token</strong>{" "}
      {rent === undefined ? "Checking Solana account rent…" : rent === null
        ? "Couldn’t estimate rent for the two shared accounts. Check the SOL charge in your wallet."
        : <>Opening two shared accounts costs about <strong>{formatBalance(rent, 9)} SOL</strong> in rent, plus network fees.</>}
      {" "}Withdrawing your tokens won’t return this rent.
      {rent != null && publicSol !== null && publicSol <= rent && (
        <span role="status"> Your wallet holds {formatBalance(publicSol, 9)} SOL. Add SOL before shielding.</span>
      )}
    </div>
  );
}
