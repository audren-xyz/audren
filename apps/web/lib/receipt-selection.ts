/** Keep the requested selection intact across refreshes. The caller blocks
 * sharing when any selected receipt is unavailable. No receipt data goes
 * into the copy control beyond the identities and optional public signatures. */
export function receiptSelection<T extends { id: string; receipt: { txSignature?: string } }>(
  items: readonly T[], selectedIds: readonly string[], cluster: string, label: string, includeTxSig: boolean,
) {
  const requested = new Set(selectedIds);
  const selectedItems = items.filter((item) => requested.has(item.id));
  const validSelectedSet = new Set(selectedItems.map((item) => item.id));
  const missingReceipts = requested.size - validSelectedSet.size;
  const copyScope = missingReceipts || !selectedItems.length ? "" : JSON.stringify([
    cluster, label, includeTxSig,
    selectedItems.map((item) => [item.id, includeTxSig ? item.receipt.txSignature : null]),
  ]);
  return { validSelectedSet, selectedItems, missingReceipts, copyScope };
}
