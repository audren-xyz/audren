"use client";

import { useCopyText } from "./useCopyText";
import { ArrowUpRight, Check, Copy } from "lucide-react";

interface CopyableIdProps {
  /** Full address, PDA, commit SHA, or hex digest copied to clipboard. */
  value: string;
  /** Optional shortened display text (defaults to `value`). */
  display?: string;
  /** Optional external link (e.g. Solscan account URL or GitHub commit URL). */
  href?: string;
  /** Optional short label rendered before the value (e.g. "Program"). */
  prefix?: string;
  /** Tooltip for the external link. */
  linkTitle?: string;
  /** Accessible label for the copy button. */
  copyLabel?: string;
  /** Allow breaking long full strings across lines (for full hashes / program IDs in cards or tables). */
  breakAll?: boolean;
  className?: string;
}

export function CopyableId({
  value,
  display,
  href,
  prefix,
  linkTitle,
  copyLabel,
  breakAll = false,
  className = "",
}: CopyableIdProps) {
  const { status, copy, dismiss } = useCopyText(value);
  const copied = status === "copied";
  const shown = display ?? value;

  return (
    <span className={`copyable-id mono ${className}`.trim()}>
      {prefix && <span className="copyable-id-prefix">{prefix}</span>}
      {href ? (
        <a
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          className={`copyable-id-link ${breakAll ? "copyable-id-break" : ""}`.trim()}
          title={linkTitle ?? `Inspect ${value} on Solscan`}
        >
          <span>{shown}</span>
          <ArrowUpRight size={12} aria-hidden="true" className="copyable-id-ext" />
        </a>
      ) : (
        <code className={`copyable-id-code ${breakAll ? "copyable-id-break" : ""}`.trim()} title={value}>
          {shown}
        </code>
      )}
      <button
        type="button"
        className={`copyable-id-btn ${copied ? "is-copied" : ""}`.trim()}
        onClick={copy}
        aria-label={copied ? "Copied to clipboard" : (copyLabel ?? `Copy ${value}`)}
        title={copied ? "Copied!" : `Copy ${value}`}
      >
        {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
      </button>
      {status === "manual" && (
        <span className="manual-copy" role="status">
          Clipboard blocked. Copy the full value here.
          <input
            aria-label="Full value for manual copy"
            readOnly
            autoFocus
            value={value}
            onFocus={(event) => event.currentTarget.select()}
            onBlur={dismiss}
          />
        </span>
      )}
    </span>
  );
}
