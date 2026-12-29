/** The network a result is about, by name. Devnet tokens look like the real ones, so their results say what they are worth. */
export function networkStatement(cluster: string): string {
  return cluster === "devnet" ? "On Solana Devnet: test tokens, no value." : "On Solana Mainnet.";
}
