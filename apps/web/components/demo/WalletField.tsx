import { useCallback, useEffect, useRef, useState } from "react";
import { Loader2, Plus } from "lucide-react";
import { isValidSolanaPubkey } from "./demo-types";

/**
 * Amounts belong to the wallet, network, asset and (where applicable) Card shown
 * beside the field. Drop a draft before painting a different unit, including when
 * the selected asset disappears during sync. An old async callback cannot restore it.
 */
export function useScopedDraft<T extends string | null>(scope: string, initial: T) {
  const [draft, setDraft] = useState({ scope, value: initial });
  const setValue = useCallback((value: T) => {
    setDraft((current) => current.scope === scope ? { scope, value } : current);
  }, [scope]);
  if (draft.scope !== scope) setDraft({ scope, value: initial });
  return [draft.scope === scope ? draft.value : initial, setValue] as const;
}

export function fieldFeedback(name: string, error: string | null) {
  if (!error) return {};
  return { "aria-invalid": true, "aria-describedby": `${name}-error` } as const;
}

export function FieldError({ name, error }: { name: string; error: string | null }) {
  if (!error) return null;
  return <span className="wallet-field-error" role="status" id={`${name}-error`}>{error}</span>;
}

/** Keep validation and RPC failures at the field, also when Enter submits it. */
export function MintField({ name, knownMint, disabled, add }: {
  name: "customAssetMint" | "permissionCustomMint" | `cardMint-${string}`;
  knownMint?: string;
  disabled?: boolean;
  add: (mint: string) => Promise<boolean>;
}) {
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const field = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!error || !field.current) return;
    const bounds = field.current.getBoundingClientRect();
    if (bounds.top >= 0 && bounds.top < innerHeight && bounds.bottom > innerHeight) {
      field.current.scrollIntoView({ block: "center" });
    }
  }, [error]);

  async function submit() {
    const mint = knownMint ?? draft.trim();
    if (!mint || busy || disabled) return;
    if (!isValidSolanaPubkey(mint)) {
      setError("Enter a valid Solana token mint address.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      if (await add(mint)) setDraft("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not verify this token mint. Try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div ref={field}>
      <div style={{ display: "flex", gap: 6 }}>
        {!knownMint && <input
          name={name}
          aria-label="Add any SPL or Token-2022 mint address"
          {...fieldFeedback(name, error)}
          type="text"
          autoCapitalize="none"
          spellCheck={false}
          value={draft}
          disabled={disabled || busy}
          onChange={(event) => { setDraft(event.target.value); setError(null); }}
          onKeyDown={(event) => {
            if (event.key !== "Enter" || event.nativeEvent.isComposing) return;
            event.preventDefault();
            void submit();
          }}
          placeholder="Add SPL / Token-2022 mint…"
          style={{ flex: 1, minWidth: 0, padding: "9px 11px", border: "1px solid var(--rule)", borderRadius: 4, background: "var(--paper)", fontFamily: "var(--font-mono)", fontSize: 12 }}
        />}
        <button type="button" className="btn-secondary" disabled={disabled || busy || !(knownMint ?? draft.trim())} onClick={() => void submit()}
          aria-describedby={knownMint && error ? `${name}-error` : undefined}
          style={{ whiteSpace: "nowrap", flexShrink: 0, minWidth: 74, padding: "8px 12px", fontSize: 12.5 }}>
          {busy ? <><Loader2 size={13} className="animate-spin" /> Checking…</> : <><Plus size={13} /> {knownMint ? "Add token to assets" : "Add"}</>}
        </button>
      </div>
      <FieldError name={name} error={error} />
    </div>
  );
}
