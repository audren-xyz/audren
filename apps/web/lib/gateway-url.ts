import {
  AUDREN_ERROR,
  GatewayClientError,
  HttpBoundsError,
  SolanaRpcHttpError,
  describeAudrenError,
  normalizeRemoteBaseUrl,
  sanitizeRemoteText,
} from "@audren-xyz/sdk";

type GatewayUrlCheck =
  | { ok: true; baseUrl: string; origin: string; host: string }
  | { ok: false; reason: string };

/**
 * The single rule for every gateway address the wallet accepts, whether it arrives in a link or is typed:
 * `https://` anywhere, `http://` only on this machine, no embedded credentials. `baseUrl` is the exact
 * address requests go to; `origin` and `host` are what the interface shows.
 */
export function checkGatewayUrl(raw: string): GatewayUrlCheck {
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  if (!trimmed) return { ok: false, reason: "Enter a gateway address that starts with https://." };
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "This is not a complete web address. Use the form https://gateway.example.com." };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, reason: `A gateway must use https://, not ${sanitizeRemoteText(parsed.protocol, 16)}` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "A gateway address cannot contain a username or password." };
  }
  // Requests go to fixed paths under the address, so a query string or fragment could never be sent as typed.
  if (parsed.search || parsed.hash) {
    return { ok: false, reason: "A gateway address cannot contain a query string (?…) or a fragment (#…). Remove it." };
  }
  // A browser's content security policy cannot name an IPv6 loopback source, so the request would be blocked.
  if (parsed.protocol === "http:" && parsed.hostname === "[::1]") {
    return { ok: false, reason: "Use http://localhost or http://127.0.0.1 for a gateway on this machine; browsers block http://[::1]." };
  }
  let baseUrl: string;
  try {
    baseUrl = normalizeRemoteBaseUrl(trimmed, "Gateway");
  } catch {
    return { ok: false, reason: "A gateway must use https://. Plain http:// is accepted only for localhost." };
  }
  const normalized = new URL(baseUrl);
  return { ok: true, baseUrl, origin: normalized.origin, host: normalized.host };
}

/**
 * Which gateway the wallet talks to. A custom gateway is in use only while the field still shows the
 * address that was applied from it; an empty, invalid or edited field means no gateway at all, never a
 * silent fall-back to another route.
 */
export function resolveActiveGateway(params: {
  route: "gateway" | "custom" | "direct";
  customDraft: string;
  customApplied: string;
  defaultUrl: string;
}): { url: string | null; thirdPartyHost: string | null } {
  if (params.route === "direct") return { url: null, thirdPartyHost: null };
  if (params.route === "gateway") return { url: params.defaultUrl, thirdPartyHost: null };
  const draft = checkGatewayUrl(params.customDraft);
  if (!draft.ok || draft.baseUrl !== params.customApplied) return { url: null, thirdPartyHost: null };
  return { url: draft.baseUrl, thirdPartyHost: draft.baseUrl === params.defaultUrl ? null : draft.host };
}

/**
 * What to do with a gateway address that arrived in a link: ask the user (showing the full address),
 * report why it was ignored, or nothing once dismissed. It is never applied without a click.
 */
export function linkedGatewayPrompt(
  param: string | null,
  dismissedParam: string | null,
  defaultUrl?: string,
): { kind: "none" } | { kind: "confirm"; baseUrl: string; host: string } | { kind: "rejected"; reason: string } {
  if (!param || param === dismissedParam) return { kind: "none" };
  const check = checkGatewayUrl(param);
  // Opening the network's own gateway never changes a route or grants consent.
  if (check.ok && check.baseUrl === defaultUrl) return { kind: "none" };
  return check.ok ? { kind: "confirm", baseUrl: check.baseUrl, host: check.host } : { kind: "rejected", reason: check.reason };
}

const GATEWAY_REPORTED_PREFIX = "Gateway reported:";

/** Labels text that a gateway supplied so a reader never mistakes it for the wallet's own statement. */
export function gatewayReported(text: unknown, maxLen = 240): string {
  const clean = sanitizeRemoteText(typeof text === "string" ? text : String(text ?? ""), maxLen);
  return `${GATEWAY_REPORTED_PREFIX} ${clean || "no details"}`;
}

/** Raised when a gateway's own description of itself does not match what the wallet is set to use. */
export class GatewayMismatchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GatewayMismatchError";
  }
}

/** Errors whose message is already the final sentence for the user (and may quote a gateway). */
const FINAL_TEXT_ERRORS: ReadonlySet<string> = new Set([
  "GatewayMismatchError",
  "GatewayFeeBlockedError",
  "InDoubtBlockError",
  "RecordNotStoredError",
  "PaymentNotCompletedError",
  "VaultReplacedError",
  "StaleLedgerError",
  "ImplausibleSlotError",
  "ReceivingKeysError",
  "ViewingKeyError",
  "WrongNetworkError",
]);

/** Whether an error already says in full what happened to the payment it stopped. */
export const hasFinalText = (err: unknown): boolean => err instanceof Error && FINAL_TEXT_ERRORS.has(err.name);

const LEDGER_MOVED_ON = "Other payments changed the ledger first, so Solana refused this transaction. Nothing was spent. Try again.";

/** Sentences for the user in place of the SDK's, which tell a developer what to call. */
const PLAIN_PROGRAM_ERRORS: ReadonlyMap<string, string> = new Map([
  [describeAudrenError(AUDREN_ERROR.BadImtWitness), LEDGER_MOVED_ON],
  [describeAudrenError(AUDREN_ERROR.NullifierQueueFull), LEDGER_MOVED_ON],
  [describeAudrenError(AUDREN_ERROR.TicketExpired), "The transaction reached Solana after its deadline, so it did nothing. Try again."],
]);

/** Whether a gateway did not settle a payment only because the ledger moved on. The proof stays good for another request. */
export const gatewayLedgerMoved = (err: unknown): boolean =>
  err instanceof GatewayClientError && err.status === 409 && (err.code === "LEDGER_CONTENTION" || err.code === "STALE_LEDGER_ACCOUNTS");

/** One plain sentence for a gateway's error answer, followed by the gateway's own words when it sent any. */
function explainGatewayAnswer(err: GatewayClientError): string {
  // The SDK raises this code itself when an answer does not have the expected shape: the wallet's verdict, not gateway text.
  if (err.code === "GATEWAY_MALFORMED_RESPONSE") {
    return "The gateway's answer was not in the expected format, so the wallet ignored it.";
  }
  if (err.status === 422 && err.code === "UNPRICED_MINT") {
    return "This gateway says it cannot accept fees in this token. Choose another gateway or pay in SOL with Direct Self-Pay.";
  }
  if (gatewayLedgerMoved(err)) return "The gateway could not settle this, because other payments kept changing the ledger first.";
  const ownWords = err.gatewayMessage ?? "";
  const base = `The gateway answered with an error (HTTP ${err.status}).`;
  return sanitizeRemoteText(ownWords, 240) ? `${base} ${gatewayReported(ownWords)}` : base;
}

/**
 * The sentence for an answer the wallet's own HTTP layer gave up on. It says who failed and how, and
 * leaves out the request path and the raw limit.
 */
function explainUnusableAnswer(err: HttpBoundsError): string {
  const who = err.message.startsWith("Gateway ") ? "The gateway" : err.message.startsWith("Solana RPC ") ? "Solana RPC" : null;
  if (!who) return `${err.message}.`;
  if (err.reason === "timeout") return `${who} did not answer in time.`;
  if (err.reason === "unreachable") return `${who} could not be reached, or the connection dropped before it answered.`;
  if (err.reason === "too_large") return `${who} sent an answer larger than the wallet accepts, so the wallet ignored it.`;
  return `${who} answered with a redirect, which the wallet does not follow.`;
}

/**
 * The sentence for an HTTP error status from the RPC endpoint (not a Solana error). The SDK has already
 * waited and asked again when the endpoint was limiting requests, so this is what was left after that.
 */
function explainRpcHttpError(err: SolanaRpcHttpError): string {
  if (err.status === 429) {
    const pause = err.retryAfterMs !== undefined ? ` It asked for a pause of ${Math.ceil(err.retryAfterMs / 1000)} s.` : "";
    return `Solana RPC is limiting requests (HTTP 429) after retries.${pause} Refresh your Vault shortly.`;
  }
  // This site's own Worker answers 501 when its operator set no RPC for the network.
  if (err.status === 501) return "This site is not connected to Solana for this network. Its operator has to set an RPC endpoint. Your funds are safe.";
  return `Solana RPC could not complete the request (HTTP ${err.status}).`;
}

/**
 * Turns a failure into the sentence shown to the user. A gateway's answer is stated once, and any text
 * the gateway sent is quoted and labelled as the gateway's own words; it is never interpreted as a
 * Solana program error. Only errors raised by the wallet itself or by Solana RPC are translated into
 * program-error explanations.
 */
export function explainOperationError(err: unknown): string {
  if (err instanceof GatewayClientError) return explainGatewayAnswer(err);
  if (err instanceof HttpBoundsError) return explainUnusableAnswer(err);
  if (err instanceof SolanaRpcHttpError) return explainRpcHttpError(err);
  if (err instanceof Error && hasFinalText(err)) return err.message;
  const raw = err instanceof Error ? err.message : String(err);
  if (/^Solana RPC sendTransaction error \(-32(?:002|602)\):.*\b(?:expired blockhash|blockhash not found|blockhash expired)\b/i.test(raw)) {
    return "The transaction's Solana blockhash expired before broadcast (~45–60 s).";
  }
  const text = describeAudrenError(raw);
  return PLAIN_PROGRAM_ERRORS.get(text) ?? text;
}

/** Whether the program refused a spend only because other payments changed the nullifier tree. The proof stays good. */
export const isLedgerMovedOn = (err: unknown): boolean => explainOperationError(err) === LEDGER_MOVED_ON;
