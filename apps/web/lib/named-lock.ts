/**
 * Runs `fn` alone among everything that asks for the same `name`.
 *
 * With the Web Locks API the exclusion covers every tab of this origin. Where that API is missing, the
 * callers in this tab are still run one after the other; other tabs are then not excluded, which is
 * the most a page can do without it.
 */
const queues = new Map<string, Promise<unknown>>();

/** Returns `true` iff enforceable origin-wide Web Locks (`navigator.locks.request`) are available in this runtime. */
export function hasOriginWebLocks(): boolean {
  return typeof navigator !== "undefined" && typeof navigator.locks?.request === "function";
}

export function runExclusive<T>(name: string, fn: () => T | Promise<T>): Promise<T> {
  const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
  // The callback is async so that a throw inside it rejects the request and releases the lock.
  if (locks?.request) return locks.request(name, async () => fn()) as Promise<T>;
  const run = (queues.get(name) ?? Promise.resolve())
    .then(() => fn())
    .finally(() => {
      if (queues.get(name) === settled) queues.delete(name);
    });
  const settled = run.then(
    () => undefined,
    () => undefined,
  );
  queues.set(name, settled);
  return run;
}

/** Runs `fn` like `runExclusive`, but only when nobody holds `name` at this moment; otherwise it answers `null` at once. */
export async function runIfFree<T>(name: string, fn: () => T | Promise<T>): Promise<{ value: T } | null> {
  const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
  if (locks?.request) return locks.request(name, { ifAvailable: true }, async (lock) => (lock ? { value: await fn() } : null));
  return queues.has(name) ? null : { value: await runExclusive(name, fn) };
}

/** Takes `name` until the function it returns is called, or this tab is gone. */
export function holdLock(name: string): Promise<() => void> {
  return new Promise((taken, failed) => {
    runExclusive(name, () => new Promise<void>((release) => taken(release))).catch(failed);
  });
}
