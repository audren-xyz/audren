"use client";

import { useEffect, useRef } from "react";
import type { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { loadVerifiedProver, yieldToPaint } from "./demo-types";

// One worker per mounted sample, reused for reruns. Browsers without workers
// can still run the identical SDK example after the progress label paints.
export function useSampleWorker<Input, Output>(
  create: () => Worker,
  evaluate: (input: Input, prover: AudrenWasmProver) => Output,
  failure: (error: unknown) => Output,
) {
  const worker = useRef<Worker | null>(null);
  const mounted = useRef(false);

  useEffect(() => {
    mounted.current = true;
    try {
      const task = create();
      worker.current = task;
      task.onerror = () => {
        task.terminate();
        worker.current = null;
      };
    } catch {
      // Use the local fallback when the visitor requests a check.
    }
    return () => {
      mounted.current = false;
      worker.current?.terminate();
      worker.current = null;
    };
  }, [create]);

  return (input: Input, finish: (data: Output) => void) => {
    const task = worker.current;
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
    task.onmessage = ({ data }: MessageEvent<Output>) => finish(data);
    task.onerror = fallback;
    task.onmessageerror = fallback;
    try {
      task.postMessage(input);
    } catch {
      void fallback();
    }
  };
}
