/**
 * `@audren-xyz/sdk/worker` — Non-blocking Web Worker Prover Client (`0 B` proving key!).
 */

import type { WasmJoinSplitRequest, WasmJoinSplitResult } from "./prover-entry.js";
import { serializeWitnessWire } from "./prover-entry.js";
import { SW_MODE } from "./constants.js";

export class AudrenWorkerProverClient {
  private readonly worker: Worker;
  private reqId = 1;
  private pending = new Map<number, { resolve: (v: WasmJoinSplitResult) => void; reject: (e: Error) => void }>();

  constructor(workerUrl: string | URL, wasmUrl: string) {
    this.worker = new Worker(workerUrl, { type: "module" });
    this.worker.onmessage = (ev: MessageEvent) => {
      const { id, ok, proofBytes, pubInputsBytes, proveMs, error } = ev.data ?? {};
      const slot = this.pending.get(id);
      if (!slot) return;
      this.pending.delete(id);
      if (ok) slot.resolve({ proofBytes, pubInputsBytes, proveMs });
      else slot.reject(new Error(error ?? "Worker proving failed"));
    };
    this.worker.postMessage({ type: "init", wasmUrl });
  }

  prove(req: WasmJoinSplitRequest): Promise<WasmJoinSplitResult> {
    const id = this.reqId++;
    const wire = serializeWitnessWire(req);
    const seed = req.seed ? req.seed.slice() : crypto.getRandomValues(new Uint8Array(32));
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.worker.postMessage(
        { type: "prove", id, mode: req.mode ?? SW_MODE.SW128_DB, wire, seed },
        [wire.buffer, seed.buffer],
      );
    });
  }

  terminate(): void {
    this.worker.terminate();
    for (const [, p] of this.pending) p.reject(new Error("Worker terminated"));
    this.pending.clear();
  }
}
