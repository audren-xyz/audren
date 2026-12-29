import { base58Decode, formatTokenAmount, parseTokenAmount } from "@audren-xyz/sdk";

export function isValidBase58Pubkey(raw: string): boolean {
  try {
    return base58Decode(raw.trim()).length === 32;
  } catch {
    return false;
  }
}

type GatewaySettings = {
  cluster: "mainnet-beta" | "devnet";
  pricingMode: "cost-recovery" | "subsidized";
  priceOracle: "jupiter" | "static";
  feeOwner: string;
  dailyCapSol: string;
  marginPct: string;
  staticSolUsd: string;
  corsOrigins: string;
};

type Field = "feeOwner" | "dailyCapSol" | "marginPct" | "staticSolUsd" | "corsOrigins";
const numeric = /^(?:\d+(?:\.\d*)?|\.\d+)$/;

function unitsInRange(raw: string, decimals: number, max: bigint) {
  if (!numeric.test(raw.trim())) return null;
  try {
    const units = parseTokenAmount(raw.trim(), decimals);
    return units <= max ? units : null;
  } catch {
    return null;
  }
}

/** One origin exactly as a browser sends it, since the gateway compares whole strings; `null` when it is not one. */
function browserOrigin(raw: string): string | null {
  if (raw.includes("*")) return null;
  // Wallet extensions and app shells use schemes of their own, which `URL` gives no origin for.
  if (!/^https?:/i.test(raw)) return /^[a-z][a-z0-9+.-]*:\/\/[^\s/?#@]+$/i.test(raw) ? raw : null;
  try {
    const url = new URL(raw);
    return url.href === `${url.origin}/` ? url.origin : null;
  } catch {
    return null;
  }
}

/** Build both outputs from the same validated values. In particular, never omit a
 * malformed daily cap and let the runtime substitute its default. Zero is explicit. */
export function gatewaySettings(input: GatewaySettings) {
  const errors: Partial<Record<Field, string>> = {};
  const vars: Record<string, string> = {};
  if (input.feeOwner.trim()) {
    if (!isValidBase58Pubkey(input.feeOwner)) errors.feeOwner = "Enter a valid Solana address or leave this blank to use the operator wallet.";
    else vars.FEE_OWNER = input.feeOwner.trim();
  }
  const margin = unitsInRange(input.marginPct, 2, 5000n);
  if (input.pricingMode === "cost-recovery") {
    if (margin === null) errors.marginPct = "Enter a margin from 0 to 50% with at most two decimal places.";
    else vars.MARGIN_BPS = String(margin);
  }
  const cap = unitsInRange(input.dailyCapSol, 9, 1000_000_000_000n);
  if (cap === null) errors.dailyCapSol = "Enter a daily cap from 0 to 1,000 SOL with at most nine decimal places.";
  else vars.MAX_DAILY_SPONSORED_SOL = formatTokenAmount(cap, 9, 9);

  if (input.pricingMode === "cost-recovery" && input.priceOracle === "static") {
    if (input.cluster === "mainnet-beta") vars.PRICE_ORACLE = "static";
    const rate = input.staticSolUsd.trim();
    if (rate || input.cluster === "mainnet-beta") {
      if (!numeric.test(rate) || !Number.isFinite(Number(rate)) || Number(rate) <= 0) {
        errors.staticSolUsd = "Enter a positive SOL price in USD.";
      } else vars.SOL_PRICE_USD = String(Number(rate));
    }
  }
  const origins = input.corsOrigins.split(",").map((o) => o.trim()).filter(Boolean);
  if (!origins.includes("*")) {
    const exact = origins.map(browserOrigin);
    if (exact.length === 0 || exact.includes(null)) {
      errors.corsOrigins = "Enter * to allow every website, or full origins separated by commas, such as https://app.example.com.";
    } else vars.CORS_ORIGINS = [...new Set(exact)].join(",");
  }
  const firstInvalid = Object.keys(errors)[0] as Field | undefined;
  return { errors, firstInvalid, vars: firstInvalid ? null : vars, marginPct: margin === null ? null : Number(margin) / 100 };
}

/**
 * The Worker configuration the page hands to an operator.
 *
 * It does not pin `workers_dev`: wrangler then serves the workers.dev address only while the config names no
 * `routes`. Once the operator adds a domain, that address is off, so a rate-limiting rule on the domain's zone
 * covers every request. Preview addresses, which such a rule would not cover either, are off.
 */
export function gatewayWranglerConfig(cluster: GatewaySettings["cluster"], vars: Record<string, string>): string {
  return JSON.stringify(
    {
      $schema: "node_modules/wrangler/config-schema.json",
      name: cluster === "devnet" ? "my-audren-gateway-devnet" : "my-audren-gateway",
      main: "src/index.ts",
      compatibility_date: "2026-11-01",
      minify: true,
      preview_urls: false,
      observability: { logs: { enabled: true, invocation_logs: false } },
      // Budgets, relay locks and operation records for every isolate; `wrangler deploy` creates it.
      durable_objects: { bindings: [{ name: "GATEWAY_STATE", class_name: "GatewayState" }] },
      migrations: [{ tag: "v1", new_sqlite_classes: ["GatewayState"] }],
      triggers: { crons: ["*/2 * * * *"] },
      vars,
    },
    null,
    2,
  );
}
