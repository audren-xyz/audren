/**
 * `@audren-xyz/sdk/worker` — Main-thread Web Worker client for zero-jank browser BLS12-381 Groth16
 * proving with isolated `warm` vs `prove` timeouts, `AbortSignal`, `CacheStorage` opt-in/fallback,
 * strict SHA-256 verification inside the worker, and clean `dispose()`.
 */

import {
  CANONICAL_UPK_SHA256,
  CANONICAL_WASM_SHA256,
  WITNESS_TOTAL_BYTES,
} from './constants.js';
import {
  encodeJoinsplitWitness,
  type JoinSplitProofResult,
  type JoinSplitWitness,
} from './prover.js';

export const DEFAULT_PROVER_WARM_TIMEOUT_MS = 30_000;
export const DEFAULT_PROVER_PROVE_TIMEOUT_MS = 45_000;

export interface ProverWorkerLike {
  onmessage: ((ev: MessageEvent<ProverWorkerReply>) => void) | null;
  onerror: ((ev: { message?: string }) => void) | null;
  onmessageerror: ((ev: unknown) => void) | null;
  postMessage(message: unknown, transfer?: Transferable[]): void;
  terminate(): void;
}

export interface ProverWorkerReply {
  id: number;
  ok: boolean;
  result?: JoinSplitProofResult;
  elapsedMs?: number;
  error?: string;
}

export interface BrowserProverClientOptions {
  /** URL (or `URL` object) pointing to `@audren-xyz/sdk/prover-worker.js` or a self-hosted copy. */
  workerUrl?: string | URL;
  /** Optional custom `Worker` factory (for bundlers like Vite/Webpack/Next.js or unit tests). */
  createWorker?: () => ProverWorkerLike;
  /** URL for `audren_circuits.wasm` (defaults to `/wasm/audren_circuits.wasm?v=<sha8>`). */
  wasmUrl?: string;
  /** URL for `audren_joinsplit.upk` (defaults to `/wasm/audren_joinsplit.upk?v=<sha8>`). */
  pkUrl?: string;
  /** Optional `CacheStorage` bucket name inside the worker (`false` disables caching). */
  cacheName?: string | false;
  /** Default warm-up timeout in ms (default `30_000`). */
  warmTimeoutMs?: number;
  /** Default proof generation timeout in ms (default `45_000`). */
  proveTimeoutMs?: number;
}

export interface BrowserProverProveOptions {
  /** Optional deterministic 32-byte RNG seed (zeroized after transfer). */
  seed32?: Uint8Array;
  /** Override prove timeout in ms. */
  timeoutMs?: number;
  /** Optional caller `AbortSignal`. */
  signal?: AbortSignal;
}

export interface BrowserProverProveOutput {
  result: JoinSplitProofResult;
  elapsedMs: number;
}

export interface BrowserProverClient {
  warm(options?: { timeoutMs?: number; signal?: AbortSignal }): Promise<void>;
  prove(
    witnessOrBytes: JoinSplitWitness | Uint8Array,
    options?: BrowserProverProveOptions,
  ): Promise<BrowserProverProveOutput>;
  dispose(): void;
}

interface PendingJob {
  kind: 'warm' | 'prove';
  resolve: (reply: ProverWorkerReply) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  cleanupAbort?: () => void;
}

function normalizePositiveTimeout(raw: number | undefined, fallback: number, label: string): number {
  if (raw === undefined) return fallback;
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw <= 0) {
    throw new RangeError(`${label} must be a positive finite number, got ${String(raw)}`);
  }
  return Math.min(2_147_483_647, Math.trunc(raw));
}

/**
 * Create a browser Web Worker prover client managing a dedicated worker instance with:
 * - Isolated `warm` vs `prove` timeouts (a background warm-up timeout never kills an active prove),
 * - `AbortSignal` cancellation without leaving poisoned workers behind,
 * - Automatic witness encoding (`JoinSplitWitness` -> `4,457 B`) + transferable `ArrayBuffer` zero-copy handoff.
 */
export function createBrowserProverClient(
  options: BrowserProverClientOptions = {},
): BrowserProverClient {
  const wasmUrl = options.wasmUrl ?? `/wasm/audren_circuits.wasm?v=${CANONICAL_WASM_SHA256.slice(0, 8)}`;
  const pkUrl = options.pkUrl ?? `/wasm/audren_joinsplit.upk?v=${CANONICAL_UPK_SHA256.slice(0, 8)}`;
  const cacheName = options.cacheName;
  const defaultWarmTimeoutMs = normalizePositiveTimeout(
    options.warmTimeoutMs,
    DEFAULT_PROVER_WARM_TIMEOUT_MS,
    'warmTimeoutMs',
  );
  const defaultProveTimeoutMs = normalizePositiveTimeout(
    options.proveTimeoutMs,
    DEFAULT_PROVER_PROVE_TIMEOUT_MS,
    'proveTimeoutMs',
  );

  let worker: ProverWorkerLike | null = null;
  let disposed = false;
  let nextRequestId = 1;
  const pending = new Map<number, PendingJob>();

  const spawnWorker = (): ProverWorkerLike => {
    if (options.createWorker) {
      return options.createWorker();
    }
    if (typeof Worker !== 'function') {
      throw new Error(
        'Browser Web Worker API is unavailable in this environment (pass createWorker or use @audren-xyz/sdk/prover directly)',
      );
    }
    const url = options.workerUrl ?? new URL('./prover-worker.js', import.meta.url);
    return new Worker(url, { type: 'module' }) as unknown as ProverWorkerLike;
  };

  const detachAndTerminate = (active: ProverWorkerLike | null): void => {
    if (!active) return;
    active.onmessage = null;
    active.onerror = null;
    active.onmessageerror = null;
    active.terminate();
  };

  const terminateAndRejectAll = (err: Error): void => {
    const active = worker;
    worker = null;
    detachAndTerminate(active);
    pending.forEach((job) => {
      clearTimeout(job.timer);
      job.cleanupAbort?.();
      job.reject(err);
    });
    pending.clear();
  };

  const ensureWorker = (): ProverWorkerLike => {
    if (disposed) {
      throw new Error('BrowserProverClient has been disposed');
    }
    if (!worker) {
      const w = spawnWorker();
      worker = w;
      w.onmessage = (ev: MessageEvent<ProverWorkerReply>) => {
        if (worker !== w) return;
        const data = ev.data;
        const job = pending.get(data.id);
        if (!job) return;
        clearTimeout(job.timer);
        job.cleanupAbort?.();
        pending.delete(data.id);
        if (data.ok) job.resolve(data);
        else job.reject(new Error(data.error ?? 'Prover worker failed'));
      };
      w.onerror = (ev: { message?: string }) => {
        if (worker !== w) return;
        terminateAndRejectAll(new Error(ev?.message || 'Prover worker error'));
      };
      w.onmessageerror = () => {
        if (worker !== w) return;
        terminateAndRejectAll(new Error('Prover worker message decode error'));
      };
    }
    return worker;
  };

  const callWorker = (
    kind: 'warm' | 'prove',
    msg: Record<string, unknown>,
    transfer: Transferable[],
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<ProverWorkerReply> => {
    if (disposed) {
      return Promise.reject(new Error('BrowserProverClient has been disposed'));
    }
    if (signal?.aborted) {
      return Promise.reject(new Error('Prover request aborted'));
    }
    let activeWorker: ProverWorkerLike;
    try {
      activeWorker = ensureWorker();
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }

    const id = nextRequestId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const job = pending.get(id);
        if (!job) return;
        const hasActiveProve = Array.from(pending.values()).some((j) => j.kind === 'prove');
        if (job.kind === 'warm' && hasActiveProve) {
          pending.delete(id);
          job.cleanupAbort?.();
          job.reject(new Error('Prover warm-up timed out while proving is active'));
          return;
        }
        terminateAndRejectAll(new Error('Prover worker timed out'));
      }, timeoutMs);

      let cleanupAbort: (() => void) | undefined;
      if (signal) {
        const onAbort = () => {
          const job = pending.get(id);
          if (!job) return;
          clearTimeout(job.timer);
          pending.delete(id);
          job.cleanupAbort?.();
          const stillHasActiveProve = Array.from(pending.values()).some((j) => j.kind === 'prove');
          if (job.kind === 'prove' && !stillHasActiveProve) {
            terminateAndRejectAll(new Error('Prover request aborted'));
          }
          job.reject(new Error('Prover request aborted'));
        };
        signal.addEventListener('abort', onAbort, { once: true });
        cleanupAbort = () => signal.removeEventListener('abort', onAbort);
      }

      pending.set(id, { kind, resolve, reject, timer, cleanupAbort });
      try {
        activeWorker.postMessage({ id, ...msg }, transfer);
      } catch (err) {
        terminateAndRejectAll(err instanceof Error ? err : new Error(String(err)));
      }
    });
  };

  return {
    async warm(opts?: { timeoutMs?: number; signal?: AbortSignal }): Promise<void> {
      const timeoutMs = normalizePositiveTimeout(opts?.timeoutMs, defaultWarmTimeoutMs, 'timeoutMs');
      await callWorker(
        'warm',
        { type: 'warm', wasmUrl, pkUrl, ...(cacheName !== undefined ? { cacheName } : {}) },
        [],
        timeoutMs,
        opts?.signal,
      );
    },

    async prove(
      witnessOrBytes: JoinSplitWitness | Uint8Array,
      opts?: BrowserProverProveOptions,
    ): Promise<BrowserProverProveOutput> {
      if (disposed) {
        throw new Error('BrowserProverClient has been disposed');
      }
      if (opts?.signal?.aborted) {
        throw new Error('Prover request aborted');
      }
      const timeoutMs = normalizePositiveTimeout(opts?.timeoutMs, defaultProveTimeoutMs, 'timeoutMs');
      const rawWitness =
        witnessOrBytes instanceof Uint8Array
          ? new Uint8Array(witnessOrBytes)
          : encodeJoinsplitWitness(witnessOrBytes);
      let seedCopy: Uint8Array | undefined;
      try {
        if (rawWitness.byteLength !== WITNESS_TOTAL_BYTES) {
          throw new RangeError(
            `Expected ${WITNESS_TOTAL_BYTES}-byte witness, got ${rawWitness.byteLength}`,
          );
        }

        const transfer: Transferable[] = [rawWitness.buffer];
        if (opts?.seed32 !== undefined) {
          if (!(opts.seed32 instanceof Uint8Array) || opts.seed32.byteLength !== 32) {
            throw new RangeError('seed32 must be a 32-byte Uint8Array');
          }
          seedCopy = new Uint8Array(opts.seed32);
          transfer.push(seedCopy.buffer);
        }

        const reply = await callWorker(
          'prove',
          {
            type: 'prove',
            wasmUrl,
            pkUrl,
            ...(cacheName !== undefined ? { cacheName } : {}),
            witnessBytes: rawWitness,
            ...(seedCopy ? { seed32: seedCopy } : {}),
          },
          transfer,
          timeoutMs,
          opts?.signal,
        );
        if (!reply.result) {
          throw new Error('Prover worker returned missing proof result');
        }
        return {
          result: reply.result,
          elapsedMs: reply.elapsedMs ?? 0,
        };
      } catch (err) {
        if (rawWitness.byteLength > 0) {
          rawWitness.fill(0);
        }
        if (seedCopy && seedCopy.byteLength > 0) {
          seedCopy.fill(0);
        }
        throw err;
      }
    },

    dispose(): void {
      disposed = true;
      terminateAndRejectAll(new Error('BrowserProverClient disposed'));
    },
  };
}
