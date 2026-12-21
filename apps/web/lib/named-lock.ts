/**
 * Runs `fn` alone among everything that asks for the same `name`.
 *
 * With the Web Locks API the exclusion covers every tab of this origin. Where that API is missing, the
 * callers in this tab are still run one after the other; other tabs are then not excluded, which is
 * the most a page can do without it.
 */
const queues = new Map<string, Promise<unknown>>();

export function runExclusive<T>(name: string, fn: () => T | Promise<T>): Promise<T> {
  const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
  // The callback is async so that a throw inside it rejects the request and releases the lock.
  if (locks?.request) return locks.request(name, async () => fn()) as Promise<T>;
  const previous = queues.get(name) ?? Promise.resolve();
  const run = previous.then(
    () => fn(),
    () => fn(),
  );
  const settled = run.then(
    () => undefined,
    () => undefined,
  );
  queues.set(name, settled);
  void settled.then(() => {
    if (queues.get(name) === settled) queues.delete(name);
  });
  return run;
}
