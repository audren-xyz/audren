import { useEffect, useRef, useState } from "react";
import { shortMintLabel } from "@audren-xyz/sdk";
import { CopyableId } from "@/components/CopyableId";
import { tokenLabel, type DiscoveredAsset } from "@/lib/asset-discovery";
import { solscanAccountUrl } from "@/lib/explorer";
import type { ReviewedCard } from "@/lib/operation-scope";
import { cardIssuerEstimate, formatBalance } from "@/lib/wallet-input";
import type { ClusterId } from "./demo-types";

/** Both ways to retire a Card must go through the same review. The parent
 * remounts this form when the selected Card or its terms change. */
export function CardReclaim({ card, asset, cluster, nonce, disabled, canReplace, onConfirm }: {
  card: ReviewedCard & { balance: bigint; rent: bigint | null; retainedRent: bigint | null };
  asset: DiscoveredAsset;
  cluster: ClusterId;
  nonce: number;
  disabled: boolean;
  canReplace: boolean;
  /** Gets the Card this review showed, so that exactly this one is closed. */
  onConfirm: (reviewed: ReviewedCard, replace: boolean) => void;
}) {
  const [reviewing, setReviewing] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!reviewing) return;
    panel.current?.focus({ preventScroll: true });
    panel.current?.scrollIntoView({ block: "nearest" });
  }, [reviewing]);
  const symbol = tokenLabel(asset);
  const estimate = cardIssuerEstimate(asset, card.balance);
  const unconfirmed = asset.isToken2022 && (asset.detailsUnavailable || asset.transferFeeEpochUnknown);
  function cancel() {
    setReviewing(false);
    opener.current?.focus();
  }
  function confirm(replace: boolean) {
    if (!reviewing || disabled || (replace && !canReplace)) return;
    setReviewing(false);
    onConfirm(card, replace);
  }
  return (
    <div className="card-reclaim">
      <button
        ref={opener}
        type="button"
        className="btn-secondary"
        aria-expanded={reviewing}
        disabled={disabled}
        onClick={() => setReviewing(!reviewing)}
      >
        Close Card &amp; reclaim funds
      </button>
      {reviewing && (
        <section ref={panel} tabIndex={-1} aria-labelledby="close-card-title" onKeyDown={(event) => {
          if (event.key === "Escape" && !disabled) cancel();
        }}>
          <strong id="close-card-title">Close Card #{nonce} permanently?</strong>
          <p className="card-reclaim-amount">
            {estimate ? "Estimated return" : "Card balance"}
            <strong>{formatBalance(estimate?.net ?? card.balance, asset.decimals)} {symbol}</strong>
            {estimate && <span>Balance {formatBalance(card.balance, asset.decimals)} less {formatBalance(estimate.fee, asset.decimals)} issuer fee</span>}
            {unconfirmed && card.balance > 0n && <span>We couldn’t check the issuer fee. The return could be lower.</span>}
          </p>
          <p>
            Return to{" "}
            <CopyableId
              value={card.reclaimDest}
              display={shortMintLabel(card.reclaimDest)}
              href={solscanAccountUrl(card.reclaimDest, cluster) ?? undefined}
              copyLabel="Copy reclaim destination address"
            />
          </p>
          <p>
            {asset.isNativeSol ? "Refundable rent goes to the same address. " : "Refundable rent goes to your connected wallet. "}
            {card.retainedRent !== null && <>{formatBalance(card.retainedRent, 9)} SOL stays reserved for the closed Card. </>}
            Transaction fees apply.
          </p>
          {canReplace && (
            <p>
              <strong>A new Card starts empty</strong> and costs {card.rent === null ? "new rent" : `${formatBalance(card.rent, 9)} SOL in rent`}
              {asset.isNativeSol ? "" : ", plus rent for any new token accounts"}.
              {" "}If your wallet asks twice, the first transaction closes the old Card even if you cancel the second.
            </p>
          )}
          <div>
            <button type="button" className="btn-secondary" disabled={disabled} onClick={cancel}>Cancel</button>
            <button type="button" className="btn-primary" disabled={disabled} onClick={() => confirm(false)}>Confirm close</button>
            {canReplace && <button type="button" className="btn-secondary" disabled={disabled} onClick={() => confirm(true)}>Close &amp; open new Card</button>}
          </div>
        </section>
      )}
    </div>
  );
}
