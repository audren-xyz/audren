"use client";

import { useCallback, useEffect, useRef } from "react";
import type { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { loadVerifiedProver, yieldToPaint } from "./demo-types";

// One worker per mounted tool, reused for reruns. Browsers without workers or where
// worker startup/dispatch fails BEFORE postMessage fall back to the main-thread prover.
// Once a request has been dispatched via postMessage, errors retire the worker and settle
// through `failure(error)` without replaying the dispatched request.
export function useProofWorker<Input, Output>(
  create: () => Worker,
  evaluate: (input: Input, prover: AudrenWasmProver) => Output,
  failure: (error: unknown) => Output,
  prewarm = true,
) {
  // Undefined means not started. Null selects the fallback for this mount.
  const worker = useRef<Worker | null | undefined>(undefined);
  const mounted = useRef(false);

  const getWorker = useCallback(() => {
    if (worker.current !== undefined) return worker.current;
    try {
      const task = create();
      worker.current = task;
      task.onerror = () => {
        task.terminate();
        worker.current = null;
      };
    } catch {
      worker.current = null;
    }
    return worker.current;
  }, [create]);

  const retire = useCallback(() => {
    worker.current?.terminate();
    worker.current = undefined;
  }, []);

  useEffect(() => {
    mounted.current = true;
    if (prewarm) getWorker();
    return () => {
      mounted.current = false;
      retire();
    };
  }, [getWorker, prewarm, retire]);

  const run = (input: Input, finish: (data: Output) => void) => {
    // A Vault refresh may finish after the user left the proof view.
    if (!mounted.current) return;
    const task = getWorker();
    const fallback = async () => {
      task?.terminate();
      worker.current = null;
      try {
        await yieldToPaint();
        const prover = await loadVerifiedProver();
        if (mounted.current) finish(evaluate(input, prover));
      } catch (error) {
        if (mounted.current) finish(failure(error));
      }
    };
    if (!task) return void fallback();

    let settled = false;
    const settleDispatchedFailure = (error: unknown) => {
      if (settled) return;
      settled = true;
      task.onmessage = null;
      task.onerror = null;
      task.onmessageerror = null;
      try { task.terminate(); } catch { /* ignore */ }
      if (worker.current === task) worker.current = undefined;
      if (mounted.current) finish(failure(error));
    };

    task.onmessage = ({ data }: MessageEvent<Output>) => {
      if (settled) return;
      settled = true;
      task.onmessage = null;
      task.onerror = null;
      task.onmessageerror = null;
      if (mounted.current) finish(data);
    };
    task.onerror = (ev: ErrorEvent) =>
      settleDispatchedFailure(new Error(ev?.message || "Proof worker failed after dispatch"));
    task.onmessageerror = () =>
      settleDispatchedFailure(new Error("Proof worker message deserialization failed after dispatch"));

    try {
      task.postMessage(input);
    } catch {
      // Pre-dispatch synchronous postMessage failure: never reached the worker, safe to run fallback once.
      settled = true;
      task.onmessage = null;
      task.onerror = null;
      task.onmessageerror = null;
      void fallback();
    }
  };
  return { run, retire };
}
