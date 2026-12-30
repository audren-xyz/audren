"use client";

import { Download, KeyRound, Loader2 } from "lucide-react";
import { useEffect, useRef } from "react";
import { bytesToHex, digestToBytes, type AudrenWallet } from "@audren-xyz/sdk";
import { explainOperationError } from "@/lib/gateway-url";
import { proveViewingKeyInWorkerOrMain } from "./demo-types";
import { WalletCopyButton } from "./WalletCopyButton";
import { useScopedState } from "./WalletField";

const BUTTON_STYLE = { fontSize: 12, padding: "6px 10px" } as const;

type Export = { status: "none" | "making" } | { status: "made"; key: string } | { status: "failed"; reason: string };

/**
 * Hands out the wallet's `audfvk1…` key. The key carries a proof, so it is made only on request, and it is kept only while
 * the same wallet stays on this screen.
 */
export function WatchOnlyKeyExport({ wallet, disabled = false }: { wallet: AudrenWallet; disabled?: boolean }) {
  const walletId = bytesToHex(digestToBytes(wallet.ownerPk));
  const [made, setMade] = useScopedState<Export>(walletId, { status: "none" });
  const download = useRef<HTMLButtonElement>(null);
  const key = made.status === "made" ? made.key : "";

  // The button that had the focus is gone once the key is there.
  useEffect(() => {
    if (key && document.activeElement === document.body) download.current?.focus({ preventScroll: true });
  }, [key]);

  async function makeKey() {
    setMade({ status: "making" });
    try {
      const text = await proveViewingKeyInWorkerOrMain(wallet);
      setMade({ status: "made", key: text });
    } catch (e) {
      setMade({ status: "failed", reason: explainOperationError(e) });
    }
  }

  function saveFile() {
    const url = URL.createObjectURL(new Blob([key], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `audren-watch-only-key-${walletId.slice(0, 8)}.txt`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-start", gap: 6, fontSize: 12, lineHeight: 1.5, color: "var(--ink-secondary)" }}>
      <span>
        <strong style={{ color: "var(--ink)" }}>You cannot take this key back.</strong> Whoever has it sees every payment of this vault, past and future. It cannot spend.
      </span>
      {key ? (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
          <button ref={download} type="button" className="btn-secondary" style={BUTTON_STYLE} onClick={saveFile}>
            <Download size={12} aria-hidden /> Save key as a file
          </button>
          <WalletCopyButton label="Copy audfvk1…" scope={walletId} read={() => key} sensitive style={BUTTON_STYLE} />
        </div>
      ) : (
        <button type="button" className="btn-secondary" style={BUTTON_STYLE} disabled={disabled || made.status === "making"} onClick={() => void makeKey()}>
          {made.status === "making" ? <Loader2 size={12} className="animate-spin" aria-hidden /> : <KeyRound size={12} aria-hidden />}
          {made.status === "making" ? "Making the key…" : "Make watch-only key (audfvk1…)"}
        </button>
      )}
      <span role="status">
        {made.status === "making" && "This takes as long as the proof of one payment. Keep this page open."}
        {key && `The key is ${key.length.toLocaleString("en-US")} characters long, so a file is easier to pass on than the text.`}
      </span>
      {made.status === "failed" && (
        <span role="alert" style={{ color: "var(--vermilion)" }}>The key was not made. {made.reason}</span>
      )}
    </div>
  );
}
