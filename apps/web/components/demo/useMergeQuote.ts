import { useEffect, useMemo, useState } from "react";
import type { AssetIdKb, AudrenLedgerState, RecoveredNote } from "@audren-xyz/sdk";
import type { WalletGateway } from "@/lib/gateway-fee";
import { explainOperationError } from "@/lib/gateway-url";
import { largestTwoNotes, totalOf } from "@/lib/note-quotes";
import {
  formatWithdrawalNotesKey, newImtShardsOf, quotePreview, resolveMergeFeeQuote, vaultQuoteRequest,
  type SendFeePreviewRecord,
} from "@/lib/withdrawal-plan";

/** The fee for combining two notes is independent of the unfinished payment. */
export function useMergeQuote({
  enabled, mint, assetId, notes, ledger, client, gatewayUrl,
}: {
  enabled: boolean;
  mint: string;
  assetId?: AssetIdKb;
  notes: readonly RecoveredNote[];
  ledger: AudrenLedgerState | null;
  client: WalletGateway | null;
  gatewayUrl: string | null;
}) {
  const topTwo = useMemo(() => assetId ? largestTwoNotes(notes, assetId) : [], [assetId, notes]);
  const total = totalOf(topTwo);
  const [preview, setPreview] = useState<SendFeePreviewRecord | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    let cancelled = false;
    const request = async () => {
      if (cancelled) return;
      setPreview(null);
      setError(null);
      if (!enabled || topTwo.length !== 2 || !client || !gatewayUrl || !ledger) return;
      try {
        const { quote, suiteId, newImtShards, nOut } = await resolveMergeFeeQuote(
          topTwo, (spends) => newImtShardsOf(ledger, spends),
          (suite, shards, count) => client.quote(vaultQuoteRequest({ mint, suiteId: suite, nOut: count, kemCount: 0, newImtShards: shards })),
        );
        if (!cancelled) setPreview(quotePreview(quote, { mint, kemCount: 0, gatewayUrl, suiteId, newImtShards, nOut, spends: topTwo }));
      } catch (cause) {
        if (!cancelled) setError(explainOperationError(cause));
      }
    };
    queueMicrotask(() => void request());
    return () => { cancelled = true; };
  }, [enabled, topTwo, client, gatewayUrl, mint, ledger, revision]);

  const current = enabled && preview && preview.gatewayUrl === gatewayUrl && preview.mint === mint &&
    preview.notesKey === formatWithdrawalNotesKey(topTwo) ? preview : null;
  return { preview: current, total, error, setPreview, retry: () => setRevision((n) => n + 1) };
}
