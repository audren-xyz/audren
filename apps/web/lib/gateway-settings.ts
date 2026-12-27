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
};

type Field = "feeOwner" | "dailyCapSol" | "marginPct" | "staticSolUsd";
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
  const firstInvalid = Object.keys(errors)[0] as Field | undefined;
  return { errors, firstInvalid, vars: firstInvalid ? null : vars, marginPct: margin === null ? null : Number(margin) / 100 };
}
