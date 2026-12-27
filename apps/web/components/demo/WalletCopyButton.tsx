"use client";

import { Check, Copy } from "lucide-react";
import { useEffect, useRef, useState, type CSSProperties } from "react";
import { useCopyText } from "../useCopyText";

type CopyProps = {
  label: string;
  className?: string;
  style?: CSSProperties;
  sensitive?: boolean;
} & ({ value: string } | { scope: string; read: () => string; sensitive: true });

/** A denied clipboard request must not expose a secret or clear a payment receipt. */
export function WalletCopyButton(props: CopyProps) {
  const { label, className = "btn-secondary", style, sensitive = false } = props;
  const id = "value" in props ? props.value : props.scope;
  const lazy = "read" in props ? props.read : undefined;
  const { status, copy, dismiss } = useCopyText(id, lazy);
  return (
    <>
      <button type="button" className={className} style={style} onClick={copy} disabled={!id}>
        {status === "copied" ? <Check size={12} aria-hidden /> : <Copy size={12} aria-hidden />}
        <span aria-live="polite">{status === "copied" ? "Copied" : label}</span>
      </button>
      {status === "manual" && (
        <ManualCopy label={label} read={lazy ?? (() => id)} sensitive={sensitive} dismiss={dismiss} />
      )}
    </>
  );
}

function ManualCopy({ label, read, sensitive, dismiss }: {
  label: string; read: () => string; sensitive: boolean; dismiss: () => void;
}) {
  const [shown, setShown] = useState(() => sensitive ? "" : read());
  const box = useRef<HTMLSpanElement>(null);
  const field = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (!shown) return;
    field.current?.focus();
    field.current?.select();
  }, [shown]);
  useEffect(() => {
    if (!sensitive) return;
    const section = box.current?.closest("details");
    const hide = () => { if (document.hidden || section?.open === false) dismiss(); };
    hide();
    section?.addEventListener("toggle", hide);
    document.addEventListener("visibilitychange", hide);
    return () => {
      section?.removeEventListener("toggle", hide);
      document.removeEventListener("visibilitychange", hide);
    };
  }, [dismiss, sensitive]);
  return (
    <span ref={box} className="manual-copy" onKeyDown={(event) => { if (event.key === "Escape") dismiss(); }}>
      <span role="status">Clipboard blocked. {shown ? "Select the full value below and copy it." : "Check who can see your screen before revealing this value."}</span>
      {shown ? (
        <input ref={field} readOnly autoComplete="off" spellCheck={false} aria-label={label + " manually"} value={shown}
          onFocus={(event) => event.currentTarget.select()} onClick={(event) => event.currentTarget.select()} />
      ) : (
        <button type="button" className="wallet-text-action" onClick={() => setShown(read())}>Show for manual copy</button>
      )}
      <button type="button" className="wallet-text-action" onClick={dismiss}>{sensitive && shown ? "Hide" : "Done"}</button>
    </span>
  );
}
