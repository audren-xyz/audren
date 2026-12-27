// Historical quote from gateway.audren.xyz on Mainnet at 12:24 UTC.
// One USDC input, two outputs including change, no new shards or page-opening rent.
export const GATEWAY_EXAMPLE = {
  date: "Dec 22, 2026",
  firstFee: "0.22",
  repeatFee: "0.04",
  firstTotal: "30.22",
  repeatTotal: "30.04",
  firstChange: "19.78",
  repeatChange: "19.96",
} as const;

// Solana base fee per signature, excluding priority fees and rent.
export const BASE_FEE_SOL = "0.000005";

// Illustrative only. A landing-page choice never changes live transaction settings.
export const FEE_ROUTES = [
  {
    id: "token",
    receipt: "Gateway · SOL",
    label: "Gateway · token fee",
    feesHref: "/faq/#costs",
    payer: "Gateway",
    note: "Alice pays a gateway in USDC. It pays Solana from its own wallet, so Alice’s wallet isn’t listed. The fee and time are public.",
  },
  {
    id: "direct",
    receipt: "Alice · SOL",
    label: "Direct · pay in SOL",
    feesHref: "/faq/#direct-fees",
    payer: "Alice",
    note: "Alice pays Solana directly in SOL. Her address, the fee and the time are public. The payment token stays hidden.",
  },
  {
    id: "sponsored",
    receipt: "Gateway · sponsored",
    label: "Gateway · sponsored",
    feesHref: "/faq/#sponsored",
    payer: "Gateway",
    note: "A sponsor covers the fee. Solana lists the gateway’s address in place of Alice’s. The time is public. The token stays hidden.",
  },
] as const;

export type FeeRoute = (typeof FEE_ROUTES)[number];

export function exampleRoute(id: string | null): FeeRoute {
  return FEE_ROUTES.find((route) => route.id === id) ?? FEE_ROUTES[0];
}

export function sampleHref(route: FeeRoute = FEE_ROUTES[0], view: "payment" | "receipt" = "payment") {
  const fee = route.id === "token" ? "" : `&sampleFee=${route.id}`;
  return view === "receipt"
    ? `/demo/?mode=permissions&view=verify${fee}#sample-receipt`
    : `/demo/?mode=sandbox${fee}`;
}

export function paymentGuideHref(route: FeeRoute, section: "getting-started" | "security") {
  return route.id === "token" ? `/#${section}` : `/?fee=${route.id}#${section}`;
}

/** Carry only the selected network between app views, never wallet fragments or custom endpoints. */
export function appHref(href: string, cluster?: string | null): string {
  if (cluster !== "devnet") return href;
  const url = new URL(href, "https://audren.xyz");
  url.searchParams.set("cluster", "devnet");
  return url.pathname + url.search + url.hash;
}
