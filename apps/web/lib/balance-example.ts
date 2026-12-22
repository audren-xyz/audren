// Only these two links open the guided, local proof. Plain permissions URLs
// (including the existing prefilled forms) keep their normal vault behavior.
export const BALANCE_EXAMPLES = {
  "vip-sol": { threshold: "20", minimum: "20 SOL", balance: "30 SOL", audience: "Membership group" },
  "otc-usdc": { threshold: "10000", minimum: "10,000 USDC", balance: "15,000 USDC", audience: "Trading desk" },
} as const;

export type BalanceExample = keyof typeof BALANCE_EXAMPLES;

export function balanceHref(id: BalanceExample, preview = false) {
  return `/demo/?mode=permissions&view=balance&sample=${id}${preview ? "&preview=1" : ""}`;
}

export function balancePreviewFor(mode: string, view: string, sample: string | null, preview: string | null) {
  if (mode !== "permissions" || view !== "balance" || preview !== "1") return null;
  return sample === "vip-sol" || sample === "otc-usdc" ? sample : null;
}
