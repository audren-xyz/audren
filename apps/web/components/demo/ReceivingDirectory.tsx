import type { ReactNode } from "react";
import { shortMintLabel } from "@audren-xyz/sdk";
import { shortAddressWorks, type DirectoryState } from "@/lib/receiving-keys";
import { WalletCopyButton } from "./WalletCopyButton";

export type DirectoryReview = "register" | "switch_off" | null;

const BUTTON = { fontSize: 12.5, padding: "7px 12px" } as const;

/** What the public directory says about the connected Solana address, and the two changes the user can make to it. */
export function ReceivingDirectory({ state, solanaAddress, shortAddress, canSign, review, onReview, onRegister, onSwitchOff, disabled }: {
  state: DirectoryState;
  solanaAddress: string;
  shortAddress: string;
  /** Whether the Solana wallet can sign messages. */
  canSign: boolean;
  /** The change the user is being asked about. Nothing is signed or sent before the answer. */
  review: DirectoryReview;
  onReview: (review: DirectoryReview) => void;
  onRegister: () => void;
  onSwitchOff: () => void;
  disabled: boolean;
}) {
  if (state === "unknown") return null;
  const wallet = <code title={solanaAddress}>{shortMintLabel(solanaAddress)}</code>;
  const canRegister = state === "none" || state === "bad_signature";
  const text: Record<Exclude<DirectoryState, "unknown">, ReactNode> = {
    none: <>Optional: register your Solana address {wallet}, and people can pay it privately without asking you for the long address.</>,
    registered: <>People can pay your Solana address {wallet} privately. The payments arrive in this Vault.</>,
    bad_signature: <>Payments to your Solana address {wallet} are refused, because its registration has no valid signature. Register again to repair it. Your keys stay the same.</>,
    other_keys: <>Your Solana address {wallet} is registered with the keys of another Vault, and a registration never changes its keys. Payments to it arrive in that other Vault. To be paid into this one, share the long address above.</>,
    off: <>Private payments to your Solana address {wallet} are switched off for good. Share the long address above instead.</>,
  };
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: 12.5, lineHeight: 1.5, color: "var(--muted)" }}>
      <span role={state === "bad_signature" || state === "other_keys" ? "alert" : "status"}>{text[state]}</span>
      {canRegister && !canSign && (
        <span>Your Solana wallet cannot sign messages, which the registration needs. The long address always works without it.</span>
      )}
      {!review && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
          {shortAddressWorks(state) && <WalletCopyButton label="Copy short aud1…" value={shortAddress} style={BUTTON} />}
          {canRegister && canSign && (
            <button type="button" className={state === "none" ? "btn-secondary" : "btn-primary"} style={BUTTON} disabled={disabled} onClick={() => onReview("register")}>
              {state === "none" ? "Register Solana address" : "Repair registration"}
            </button>
          )}
          {state !== "none" && state !== "off" && (
            <button type="button" className="btn-secondary" style={BUTTON} disabled={disabled} onClick={() => onReview("switch_off")}>
              Switch off…
            </button>
          )}
        </div>
      )}
      {review && (review === "register" ? canRegister : state !== "none" && state !== "off") && (
        <section aria-label={review === "register" ? "Register your Solana address" : "Switch off private payments"}
          style={{ padding: "10px 12px", borderRadius: 4, border: "1px solid #c97a16", background: "rgba(201, 122, 22, 0.08)", color: "var(--ink)", display: "flex", flexDirection: "column", gap: 8 }}>
          <strong>{review === "register" ? "These keys are permanent" : `Switch off private payments to ${shortMintLabel(solanaAddress)} for good?`}</strong>
          <span>
            {review === "register"
              ? <>Solana address {wallet} will always point to this Vault. You can switch the entry off later, but never move it to another Vault, so keep this Vault&apos;s recovery seed. Everyone can see that this Solana address uses Audren, never your payments. Your wallet asks twice: once to sign the keys, once to send the registration.</>
              : <>Nobody can pay {wallet} privately after that, and it can never be registered again. The short aud1… address stops working too. {state === "other_keys" ? "The other Vault" : "Your Vault"} keeps its funds, and its long address keeps working.</>}
          </span>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            <button type="button" className="btn-primary" style={BUTTON} disabled={disabled} onClick={review === "register" ? onRegister : onSwitchOff}>
              {review === "register" ? "Sign and register" : "Switch off for good"}
            </button>
            <button type="button" className="btn-secondary" style={BUTTON} disabled={disabled} onClick={() => onReview(null)}>Cancel</button>
          </div>
        </section>
      )}
    </div>
  );
}
