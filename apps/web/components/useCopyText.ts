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
      await navigator.clipboard.writeText(readValue ? readValue() : text);
      if (attempt.current === id) setResult({ value: text, status: "copied" });
    } catch {
      if (attempt.current === id) setResult({ value: text, status: "manual" });
    }
  }

  return { copy, status: result?.value === text ? result.status : null, dismiss: () => setResult(null) };
}
