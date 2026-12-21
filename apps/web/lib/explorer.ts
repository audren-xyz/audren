import { isPubkeyString, isTxSignature } from "@audren-xyz/sdk";

export type ExplorerCluster = "mainnet-beta" | "devnet";

function clusterQuery(cluster: ExplorerCluster): string {
  return cluster === "devnet" ? "?cluster=devnet" : "";
}

/**
 * Solscan transaction link, or `null` when the value is not a well-formed 64-byte base58 signature.
 * Callers render plain text for `null`, so untrusted input can never shape a link.
 */
export function solscanTxUrl(signature: unknown, cluster: ExplorerCluster): string | null {
  if (!isTxSignature(signature)) return null;
  return `https://solscan.io/tx/${encodeURIComponent(signature)}${clusterQuery(cluster)}`;
}

/** Solscan account link, or `null` when the value is not a well-formed 32-byte base58 address. */
export function solscanAccountUrl(address: unknown, cluster: ExplorerCluster): string | null {
  if (!isPubkeyString(address)) return null;
  return `https://solscan.io/account/${encodeURIComponent(address)}${clusterQuery(cluster)}`;
}
