// Illustrative only. A landing-page choice never changes live transaction settings.
export const FEE_ROUTES = [
  {
    id: "token",
    receipt: "Gateway · USDC fee",
    label: "Gateway · token fee",
    payer: "Gateway",
    note: "A gateway submits the payment for Alice. Its address, the fee she pays in USDC and the time are public.",
  },
  {
    id: "direct",
    receipt: "Alice · SOL",
    label: "Direct · pay in SOL",
    payer: "Alice",
    note: "Alice pays Solana directly in SOL. Her address, the fee and the time are public. The payment token stays hidden.",
  },
  {
    id: "sponsored",
    receipt: "Gateway · sponsored",
    label: "Gateway · sponsored",
    payer: "Gateway",
    note: "When available, a sponsor covers the fee. The gateway’s address and the time are public. The payment token stays hidden.",
  },
] as const;

export type FeeRoute = (typeof FEE_ROUTES)[number];

export function exampleRoute(id: string | null): FeeRoute {
  return FEE_ROUTES.find((route) => route.id === id) ?? FEE_ROUTES[0];
}

export function sampleHref(route: FeeRoute = FEE_ROUTES[0]) {
  const base = "/demo/?mode=sandbox";
  return route.id === "token" ? base : `${base}&sampleFee=${route.id}`;
}
