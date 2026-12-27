"use client";

import { useEffect, useRef, useState } from "react";

type CopyStatus = "copied" | "manual";

/** Keep feedback with the exact text that was copied, including while a permission prompt is open. */
export function useCopyText(text: string, readValue?: () => string) {
  const [result, setResult] = useState<{ value: string; status: CopyStatus } | null>(null);
  const attempt = useRef(0);
  useEffect(() => () => { attempt.current++; }, [text]);
  useEffect(() => {
    if (result?.status !== "copied") return;
    const timeout = window.setTimeout(() => setResult(null), 1800);
    return () => window.clearTimeout(timeout);
  }, [result]);

  async function copy() {
    const id = ++attempt.current;
    try {
      const value = readValue ? readValue() : text;
      // A builder may have rejected the draft and already shown a specific error.
      if (!value) {
        setResult(null);
        return false;
      }
      await navigator.clipboard.writeText(value);
      if (attempt.current !== id) return false;
      setResult({ value: text, status: "copied" });
      return true;
    } catch {
      if (attempt.current === id) setResult({ value: text, status: "manual" });
      return false;
    }
  }

  function dismiss() {
    attempt.current++;
    setResult(null);
  }
  return { copy, status: result?.value === text ? result.status : null, dismiss };
}
