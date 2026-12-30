/**
 * Lists the wallet keeps in the browser.
 *
 * A list that is stored but cannot be read, wholly or in part, is not an empty list. The user is told once, and before
 * anything is written in its place a copy of it goes under another name.
 */
export interface ListStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
  /** Present on sealed storage: what the browser holds under `key`, also when it does not open. */
  rawEntry?(key: string): string | null;
}

type Accept<T> = (value: unknown) => value is T;

interface DamagedCopy {
  raw: string;
  atMs: number;
  /** Whether the user has read that this list was damaged. */
  seen: boolean;
}

const copiesKey = (key: string) => `${key}:damaged`;
const storedText = (store: ListStore, key: string): string | null => store.getItem(key) ?? store.rawEntry?.(key) ?? null;

/** The entries of a stored list that can be read. `damaged` is true when something else is stored there as well. */
export function readStoredList<T>(store: ListStore, key: string, accept: Accept<T>): { items: T[]; damaged: boolean } {
  const raw = store.getItem(key);
  if (raw === null) return { items: [], damaged: storedText(store, key) !== null };
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return { items: [], damaged: true };
    const items = parsed.filter(accept);
    return { items, damaged: items.length !== parsed.length };
  } catch {
    return { items: [], damaged: true };
  }
}

function damagedCopies(store: ListStore, key: string): DamagedCopy[] {
  const raw = storedText(store, copiesKey(key));
  if (raw === null) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed as DamagedCopy[];
  } catch {
    // The copies are damaged as well. They are kept as one more copy.
  }
  return [{ raw, atMs: 0, seen: true }];
}

function saveCopies(store: ListStore, key: string, copies: readonly DamagedCopy[]): boolean {
  const text = JSON.stringify(copies);
  store.setItem(copiesKey(key), text);
  return store.getItem(copiesKey(key)) === text;
}

/** The copies including one of the list as it is stored now, if that is damaged. */
function withCurrent(store: ListStore, key: string, accept: (value: unknown) => boolean): DamagedCopy[] {
  const copies = damagedCopies(store, key);
  const raw = readStoredList(store, key, accept as Accept<unknown>).damaged ? storedText(store, key) : null;
  return raw === null || copies.some((c) => c.raw === raw) ? copies : [...copies, { raw, atMs: Date.now(), seen: false }];
}

/**
 * Writes a list and reports whether the store now holds exactly that list. Callers that are about to hand a payment to
 * anyone must stop when this returns `false`. A damaged list is copied first; without the copy nothing is written.
 */
export function writeStoredList<T>(store: ListStore, key: string, accept: Accept<T>, items: readonly T[]): boolean {
  try {
    if (readStoredList(store, key, accept).damaged && !saveCopies(store, key, withCurrent(store, key, accept))) return false;
    if (items.length === 0) {
      store.removeItem(key);
      return store.getItem(key) === null;
    }
    const raw = JSON.stringify(items);
    store.setItem(key, raw);
    return store.getItem(key) === raw;
  } catch {
    return false;
  }
}

/** Whether this list is or was damaged and the user has not read that yet. */
export function hasUnseenDamage(store: ListStore, key: string, accept: (value: unknown) => boolean): boolean {
  return withCurrent(store, key, accept).some((copy) => !copy.seen);
}

/** Notes that the user has read about the damage. The list and the copies stay as they are. */
export function markDamageSeen(store: ListStore, key: string, accept: (value: unknown) => boolean): boolean {
  try {
    return saveCopies(store, key, withCurrent(store, key, accept).map((copy) => ({ ...copy, seen: true })));
  } catch {
    return false;
  }
}
