import { useEffect, useState } from "react";
import type { AssetIdKb, AudrenLedgerState, RecoveredNote } from "@audren-xyz/sdk";
import { scheduleFeePreview } from "@/lib/fee-preview";
import type { WalletGateway } from "@/lib/gateway-fee";
import { explainOperationError } from "@/lib/gateway-url";
import {
  newImtShardsOf, quotePreview, resolveSpendFeeQuote, vaultQuoteRequest,
  type NotesCreated, type SendFeePreviewRecord,
} from "@/lib/withdrawal-plan";

type Request = () => Promise<SendFeePreviewRecord>;

/** A null request is an incomplete draft or an inactive form. A late answer belongs only to its own draft. */
export function usePaymentQuote(
  setPreview: (value: SendFeePreviewRecord | null) => void,
  request: Request | null,
) {
  const [attempt, setAttempt] = useState(0);
  const [failure, setFailure] = useState<{ request: Request; attempt: number; message: string } | null>(null);
  useEffect(() => {
    let cancelled = false;
    const cancel = scheduleFeePreview({
      complete: Boolean(request),
      clear: () => {
        setPreview(null);
        setFailure(null);
      },
      ask: async () => {
        if (!request) return;
        try {
          const preview = await request();
          if (cancelled) return;
          setPreview(preview);
          setFailure(null);
        } catch (cause) {
          if (cancelled) return;
          setPreview(null);
          setFailure({ request, attempt, message: explainOperationError(cause) });
        }
      },
    });
    return () => {
      cancelled = true;
      cancel();
    };
  }, [setPreview, request, attempt]);
  const error = failure && failure.request === request && failure.attempt === attempt ? failure.message : null;
  return { error, requested: request !== null, retry: () => setAttempt((n) => n + 1) };
}

export async function previewSpend({
  client, gatewayUrl, mint, assetId, notes, ledger, targetAmount, nOut, kemCount,
}: {
  client: WalletGateway;
  gatewayUrl: string;
  mint: string;
  assetId: AssetIdKb;
  notes: readonly RecoveredNote[];
  ledger: AudrenLedgerState | null;
  targetAmount: bigint;
  nOut: NotesCreated;
  kemCount: number;
}): Promise<SendFeePreviewRecord> {
  const { quote, selection, ...kind } = await resolveSpendFeeQuote({
    notes, assetId, targetAmount, nOut,
    countNewShards: (spends) => newImtShardsOf(ledger, spends),
    fetchQuote: (suiteId, newImtShards, outputs) =>
      client.quote(vaultQuoteRequest({ mint, suiteId, nOut: outputs, kemCount, newImtShards })),
  });
  return quotePreview(quote, { ...kind, mint, kemCount, gatewayUrl, spends: selection.ok ? selection.selected : null });
}
