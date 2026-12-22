import {
  DEFAULT_GATEWAY_FEE_POLICY,
  SYSTEM_PROGRAM_ID,
  AudrenGatewayClient,
  evaluateGatewayFee,
  formatTokenAmount,
  type GatewayFeeVerdict,
  type GatewayHealth,
  type GatewayInfo,
  type GatewayQuoteRequest,
  type GatewayQuoteResponse,
} from "@audren-xyz/sdk";
import { gatewayAmount } from "./withdrawal-plan";

export { gatewayAmount };

export type RejectedGatewayFee = Extract<GatewayFeeVerdict, { ok: false }>;

/** The asset a relay fee is taken from: always the asset the user is moving. */
export interface FeeAsset {
  /** Mint address, or the System Program address for native SOL. */
  mint: string;
  isNativeSol: boolean;
  decimals: number;
  /** Label shown next to amounts (already carries the "unverified" marker when it applies). */
  symbol: string;
}

/**
 * The wallet's handle on a gateway. It is the only way wallet code reaches a gateway:
 * - `quote` never throws on the fee policy, so the wallet can show the quoted fee with its own verdict
 *   (every other field of the quote is still validated by the SDK);
 * - it has no relay method. Proofs and taps leave only through `lib/settlement.ts`, which obtains the
 *   relay functions with `gatewayRelay`.
 */
export class WalletGateway {
  readonly #client: AudrenGatewayClient;

  /** Throws when `baseUrl` is not https (or http on this machine). `transport` replaces the browser's `fetch`. */
  constructor(baseUrl: string, transport?: { fetch: typeof fetch }) {
    this.#client = new AudrenGatewayClient(baseUrl, transport);
    relayClients.set(this, this.#client);
  }

  get baseUrl(): string {
    return this.#client.baseUrl;
  }

  info(): Promise<GatewayInfo> {
    return this.#client.info();
  }

  health(): Promise<GatewayHealth> {
    return this.#client.health();
  }

  quote(body: GatewayQuoteRequest): Promise<GatewayQuoteResponse> {
    return this.#client.quote(body, { enforceFeePolicy: false });
  }
}

const relayClients = new WeakMap<WalletGateway, AudrenGatewayClient>();

/** The calls that hand a proof or a tap to a gateway. Imported only by `lib/settlement.ts` (enforced by lint). */
export function gatewayRelay(gateway: WalletGateway): Pick<AudrenGatewayClient, "relayVault" | "relayCard"> {
  const client = relayClients.get(gateway);
  if (!client) throw new TypeError("not a wallet gateway");
  return client;
}

/**
 * Judges a relay fee against the wallet's fee policy. `feeMint` is the token the gateway says it
 * charges in; when the gateway did not say, the fee is judged as a fee in the asset being moved,
 * which is what the proof actually pays.
 */
export function judgeGatewayFee(params: {
  feeAtomic: bigint;
  feeMint?: string;
  asset: Pick<FeeAsset, "mint" | "isNativeSol">;
  amountAtomic?: bigint;
}): GatewayFeeVerdict {
  const { feeAtomic, asset } = params;
  if (feeAtomic < 0n) {
    return { ok: false, code: "malformed_fee", feeAtomic: null, reason: "Gateway fee is not a valid unsigned amount." };
  }
  const expectedFeeMint = asset.isNativeSol ? SYSTEM_PROGRAM_ID : asset.mint;
  return evaluateGatewayFee({
    quote: { totalFeeAtomic: feeAtomic.toString(), feeMint: params.feeMint ?? expectedFeeMint },
    mint: asset.isNativeSol ? SYSTEM_PROGRAM_ID : asset.mint,
    isNativeSol: asset.isNativeSol,
    amountAtomic: params.amountAtomic,
  });
}

/**
 * One fee the user chose to pay although it breaks the policy: this gateway, network and asset, for this
 * amount, at exactly this fee. Held in memory and used for one action.
 */
export interface FeeApproval {
  gatewayUrl: string;
  cluster: string;
  mint: string;
  amountAtomic: bigint;
  feeAtomic: bigint;
}

/** An approval covers one exact ask. A different amount, fee, asset, network or gateway is not covered. */
export function isFeeApproved(approval: FeeApproval | null, ask: FeeApproval): boolean {
  return Boolean(
    approval &&
      approval.gatewayUrl === ask.gatewayUrl &&
      approval.cluster === ask.cluster &&
      approval.mint === ask.mint &&
      approval.amountAtomic === ask.amountAtomic &&
      approval.feeAtomic === ask.feeAtomic,
  );
}

/**
 * Holds at most one approval and gives it to exactly one action: `runApproved` installs the approval,
 * runs the action, and removes the approval when the action ends, whether it succeeded or failed.
 */
export class FeeApprovalSlot {
  private approval: FeeApproval | null = null;

  get current(): FeeApproval | null {
    return this.approval;
  }

  clear(): void {
    this.approval = null;
  }

  async runApproved<T>(approval: FeeApproval, action: () => Promise<T>): Promise<T> {
    this.approval = approval;
    try {
      return await action();
    } finally {
      this.approval = null;
    }
  }
}

/** Raised by the relay chokepoints when a fee breaks the policy and the user has not approved it. */
export class GatewayFeeBlockedError extends Error {
  readonly verdict: RejectedGatewayFee;
  readonly asset: FeeAsset;
  readonly gatewayUrl: string;
  readonly cluster: string;
  readonly amountAtomic: bigint;
  constructor(params: { verdict: RejectedGatewayFee; asset: FeeAsset; gatewayUrl: string; cluster: string; amountAtomic: bigint }) {
    super(describeRejectedFee(params.verdict, params.asset).sentence);
    this.name = "GatewayFeeBlockedError";
    this.verdict = params.verdict;
    this.asset = params.asset;
    this.gatewayUrl = params.gatewayUrl;
    this.cluster = params.cluster;
    this.amountAtomic = params.amountAtomic;
  }

  /** The approval that would let exactly this ask through, or `null` when the ask can never be approved. */
  approval(): FeeApproval | null {
    if (!canApproveFee(this.verdict) || this.verdict.feeAtomic === null) return null;
    return {
      gatewayUrl: this.gatewayUrl,
      cluster: this.cluster,
      mint: this.asset.mint,
      amountAtomic: this.amountAtomic,
      feeAtomic: this.verdict.feeAtomic,
    };
  }
}

/**
 * The gate in front of every relay: returns when the fee is within policy or covered by the one
 * explicit approval, and throws `GatewayFeeBlockedError` otherwise. A malformed fee or a fee quoted in
 * another token can never be approved.
 */
export function assertGatewayFeeAllowed(params: {
  feeAtomic: bigint;
  feeMint?: string;
  asset: FeeAsset;
  amountAtomic: bigint;
  gatewayUrl: string;
  cluster: string;
  approval: FeeApproval | null;
}): void {
  const verdict = judgeGatewayFee(params);
  if (verdict.ok) return;
  if (
    canApproveFee(verdict) &&
    isFeeApproved(params.approval, {
      gatewayUrl: params.gatewayUrl,
      cluster: params.cluster,
      mint: params.asset.mint,
      amountAtomic: params.amountAtomic,
      feeAtomic: params.feeAtomic,
    })
  ) {
    return;
  }
  throw new GatewayFeeBlockedError({
    verdict,
    asset: params.asset,
    gatewayUrl: params.gatewayUrl,
    cluster: params.cluster,
    amountAtomic: params.amountAtomic,
  });
}

/** Only a fee that is merely expensive can be accepted by the user; a broken quote cannot. */
export function canApproveFee(verdict: RejectedGatewayFee): boolean {
  return (
    verdict.feeAtomic !== null &&
    (verdict.code === "above_lamport_ceiling" ||
      verdict.code === "above_stablecoin_ceiling" ||
      verdict.code === "above_share_ceiling")
  );
}

function exactAmount(atomic: bigint, asset: Pick<FeeAsset, "decimals" | "symbol">): string {
  return `${formatTokenAmount(atomic, asset.decimals, asset.decimals)} ${asset.symbol}`;
}

/**
 * Plain-language account of a rejected fee: what the gateway asks, why the wallet objects, and the limit
 * it was held against. `sentence` joins the three for places that show a single line.
 */
export function describeRejectedFee(
  verdict: RejectedGatewayFee,
  asset: Pick<FeeAsset, "decimals" | "symbol">,
): { asks: string; why: string; normal: string | null; sentence: string } {
  const asks =
    verdict.feeAtomic !== null ? `This gateway asks ${exactAmount(verdict.feeAtomic, asset)}` : "This gateway sent a fee the wallet cannot read";
  let why: string;
  let normal: string | null = null;
  switch (verdict.code) {
    case "above_lamport_ceiling":
    case "above_stablecoin_ceiling":
      why = "more than the wallet accepts for a relay without asking you";
      break;
    case "above_share_ceiling":
      why = `more than ${DEFAULT_GATEWAY_FEE_POLICY.maxShareBps / 100}% of the amount you are moving`;
      break;
    case "share_unknown":
      why = "and the wallet cannot judge it until an amount is entered";
      break;
    case "fee_mint_mismatch":
      why = "quoted in a different token than the one you are moving";
      break;
    default:
      why = "the value is not a valid amount";
  }
  if (verdict.ceilingAtomic !== undefined) {
    normal = `The limit is ${exactAmount(verdict.ceilingAtomic, asset)}. A payment that has to open several new ledger pages can cost more; one made a little later may not have to.`;
  }
  const sentence = `${asks}, ${why}.${normal ? ` ${normal}` : ""}`;
  return { asks, why, normal, sentence };
}

/**
 * Verdict to show beside a previewed fee. Before an amount is entered a fee in an unpriced token cannot
 * be judged, so that case stays silent until the amount is known.
 */
export function previewFeeWarning(params: {
  feeAtomic: bigint;
  feeMint?: string;
  asset: FeeAsset;
  amountAtomic?: bigint;
}): RejectedGatewayFee | null {
  const verdict = judgeGatewayFee(params);
  if (verdict.ok || verdict.code === "share_unknown") return null;
  return verdict;
}
