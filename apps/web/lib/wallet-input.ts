import { ASSET_VAULT_SIZE, type SolanaRpcClient, computeToken2022TransferFee, extractBearerLinkFromUrl, formatTokenAmount, INV_REF_LEN, SYSTEM_PROGRAM_ID, WSOL_MINT, type ParsedAssetVault } from "@audren-xyz/sdk";
import type { DiscoveredAsset, IssuerFee } from "./asset-discovery";
import { formatTransferFeeKey, parseStrictWebAmount, type SendFeePreviewRecord } from "./withdrawal-plan";

/** Whether an address fragment carries a claim link, whole or damaged, in any of the forms the app opens. */
export function carriesClaimLink(hash: string): boolean {
  return /^#(?:claim|link)=/.test(hash) || (hash.startsWith("#") && extractBearerLinkFromUrl(hash) !== null);
}

/** Whether `text`, an address bar fragment or the claim field, holds exactly this Claim Link. */
export function holdsClaimLink(text: string, link: string): boolean {
  return extractBearerLinkFromUrl(text)?.link === link;
}

/** Amounts, fees and receipts are exact. Only compact overview rows opt in to truncation. */
export function formatBalance(atomic: bigint, decimals: number, maxFrac = decimals): string {
  const formatted = formatTokenAmount(atomic, decimals, maxFrac);
  if (atomic > 0n && formatted === "0") {
    return maxFrac > 1 ? `<0.${"0".repeat(maxFrac - 1)}1` : "<1";
  }
  const [intPart, fracPart] = formatted.split(".");
  const groupedInt = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return fracPart !== undefined ? `${groupedInt}.${fracPart}` : groupedInt;
}

/** Minimum temporary funding for buffered proofs. Live rent and transaction costs can raise it. */
export function directProofAdvance(twoNotes: boolean): bigint {
  return twoNotes ? 105_000_000n : 70_000_000n;
}

const DIRECT_WALLET_RESERVE_LAMPORTS = 900_000n;
export const DIRECT_TOKEN_TAP = { existing: 5_000_000n, create: 10_000_000n } as const;

/** The reserve stays in the public wallet. It is not part of the temporary advance. */
export function directFundingShortfall(advance: bigint, available: bigint | null) {
  const required = advance + DIRECT_WALLET_RESERVE_LAMPORTS;
  if (available === null || available >= required) return null;
  return {
    reason: `Direct Self-Pay needs at least ${formatBalance(required, 9)} SOL for a ${formatBalance(advance, 9)} SOL advance and a ${formatBalance(DIRECT_WALLET_RESERVE_LAMPORTS, 9)} SOL reserve.`,
    action: `Your public wallet has ${formatBalance(available, 9)} SOL. Add ${formatBalance(required - available, 9)} SOL or choose a gateway.`,
  };
}

/** ix_register_asset_vault opens the vault and a 165-byte token account (178 with a transfer fee). */
export async function tokenSetupRent(
  rpc: Pick<SolanaRpcClient, "getMinimumBalanceForRentExemption">,
  transferFeeExtension: boolean,
): Promise<bigint> {
  const [vault, token] = await Promise.all([
    rpc.getMinimumBalanceForRentExemption(ASSET_VAULT_SIZE),
    rpc.getMinimumBalanceForRentExemption(transferFeeExtension ? 178 : 165),
  ]);
  return vault + token;
}

/** The wallet keeps this much SOL for fees, plus the actual rent of any new pages. */
export const SHIELD_SOL_RESERVE = 10_000_000n;

export function shieldLimit(balance: bigint, nativeSol: boolean, pageRent = 0n): bigint {
  const reserve = nativeSol ? SHIELD_SOL_RESERVE + pageRent : 0n;
  return balance > reserve ? balance - reserve : 0n;
}

export type TransferFee = { bps: number; max?: bigint };

export function netShieldCredit(gross: bigint, fee: TransferFee): bigint {
  return gross - computeToken2022TransferFee(gross, fee.bps, fee.max);
}

/** Capacity and the minimum apply to net credit. Max fills a gross wallet debit. */
export function maxShieldDebit(
  available: bigint,
  vault: Pick<ParsedAssetVault, "vaultTvlCap" | "trackedTvl" | "minDeposit"> | null,
  fee: TransferFee,
): bigint {
  let high = available;
  if (vault && vault.vaultTvlCap > 0n) {
    const remaining = vault.vaultTvlCap - vault.trackedTvl;
    if (remaining <= 0n) return 0n;
    if (netShieldCredit(high, fee) > remaining) {
      // Fees are rounded up, so several gross amounts can give the same credit.
      let low = 0n;
      while (low < high) {
        const mid = (low + high + 1n) / 2n;
        if (netShieldCredit(mid, fee) > remaining) high = mid - 1n;
        else low = mid;
      }
    }
  }
  const net = netShieldCredit(high, fee);
  return net > 0n && net >= (vault?.minDeposit ?? 0n) ? high : 0n;
}

/** A restored or exhausted Card can be closed but cannot spend new funds
 * here. A replacement starts with its own local state. */
export function cardActions(
  asset: DiscoveredAsset | null,
  card: { exists: boolean; tapEligibility: { exclusive: boolean } } | null,
  storageReady: boolean,
  webLocks: boolean,
) {
  const needsRefresh = Boolean(asset?.detailsUnavailable || asset?.transferFeeEpochUnknown);
  const localReady = storageReady && webLocks;
  const canOpen = localReady && Boolean(asset?.isCardSupported) && !needsRefresh;
  const canSpend = canOpen && Boolean(card?.exists && card.tapEligibility.exclusive);
  return { needsRefresh, localReady, canOpen, canSpend };
}

/** Card loads and taps each make one transfer. The issuer withholds its
 * fee from the entered amount, unlike a gateway fee paid on top. */
export function cardIssuerEstimate(asset: DiscoveredAsset | null, gross: bigint) {
  if (!asset?.isToken2022 || asset.detailsUnavailable || asset.transferFeeEpochUnknown || gross <= 0n) return null;
  const bps = asset.transferFeeBps ?? 0;
  const fee = computeToken2022TransferFee(gross, bps, asset.transferFeeMax);
  if (!fee) return null;
  const net = gross - fee;
  return {
    bps, fee, net,
    error: net <= 0n ? "The issuer fee would take the entire amount. Enter a larger amount or choose a different token." : null,
  };
}

/** Whether the net amount on screen was worked out with the issuer fee that applies now. */
export function issuerFeeAsShown(shown: IssuerFee, live: IssuerFee): boolean {
  return formatTransferFeeKey(shown) === formatTransferFeeKey(live);
}

/** Send, create-link, load and tap add the fee to the amount. Claim and
 * withdrawal have different rules and show their own net-credit estimates. */
export function quotedDebit(
  amount: bigint,
  preview: Pick<SendFeePreviewRecord, "feeLam" | "feeMint" | "mint" | "selectedNotes"> | null,
  available: bigint | null,
  decimals: number,
  symbol: string,
  source: "Vault" | "Card",
) {
  const none = { total: null as string | null, error: null as string | null };
  // A gateway can quote a draft even if the Vault read failed. A missing
  // balance is neither an empty Vault nor evidence of fragmented notes.
  if (!preview || amount <= 0n || available === null) return none;
  const { feeLam, feeMint, mint, selectedNotes } = preview;
  // Leave a fee in a different asset to the wallet's fee policy. Never add mixed units.
  if (feeMint !== undefined && feeMint !== mint && !(mint === SYSTEM_PROGRAM_ID && feeMint === WSOL_MINT)) return none;
  const debit = amount + feeLam;
  const total = `${formatBalance(debit, decimals)} ${symbol}`;
  if (debit > available) {
    const shortfall = `${formatBalance(debit - available, decimals)} ${symbol}`;
    const hint = source === "Vault" ? "Choose Max or lower the amount." : "Lower the amount or load the Card.";
    return { total, error: `With the fee, your ${source} is short by ${shortfall}. ${hint}` };
  }
  if (source === "Vault" && selectedNotes === null) {
    return { total, error: "This quote needs more than two notes. Choose Max or combine notes in Private Send." };
  }
  return { total: feeLam > 0n ? total : null, error: null };
}

type AmountLimit = { available: bigint; symbol: string; source: string };

/** Use the same exact parser for the field, its button and the eventual payment. */
export function checkAmount(raw: string, decimals: number, limit?: AmountLimit) {
  const empty = { amount: 0n, error: null as string | null, exceeds: false };
  if (!raw.trim()) return empty;
  let amount: bigint;
  try {
    amount = parseStrictWebAmount(raw, decimals);
  } catch (error) {
    const reason = error instanceof Error ? error.message : "";
    return { ...empty, error: reason || "Enter an amount using digits and a decimal point." };
  }
  if (amount <= 0n) return { ...empty, error: "Enter an amount greater than 0." };
  if (limit && amount > limit.available) {
    const max = formatTokenAmount(limit.available, decimals);
    return { ...empty, exceeds: true, error: `Only ${max} ${limit.symbol} is available ${limit.source}.` };
  }
  return { amount, error: null, exceeds: false };
}

/** Preserve the entire paste. Count the exact UTF-8 payload the wallet will send. */
export function checkReference(raw: string) {
  const bytes = new TextEncoder().encode(raw.trim()).length;
  const over = bytes - INV_REF_LEN;
  return {
    bytes,
    limit: INV_REF_LEN,
    error: over > 0
      ? `Shorten the reference by ${over} byte${over === 1 ? "" : "s"}. Some characters use more than one byte.`
      : null,
  };
}

export function parseStrictSlippageBps(raw: string): number {
  const trimmed = raw.trim();
  const val = Number(trimmed);
  if (!/^\d+$/.test(trimmed) || !Number.isInteger(val) || val < 10 || val > 5000) {
    throw new Error("Use a whole number from 10 to 5,000 basis points (0.1% to 50%).");
  }
  return val;
}

export type WalletSession = { address: string | null; revision: number };

/** A first connection belongs to the draft that requested it. Disconnecting or
 * moving away from an account starts a new draft, even when reconnecting later. */
export function nextWalletSession(previous: WalletSession, address: string | null): WalletSession {
  if (previous.address === address) return previous;
  return { address, revision: previous.revision + (previous.address === null ? 0 : 1) };
}
