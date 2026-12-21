/**
 * When a fee preview may ask a gateway for a quote.
 *
 * A quote request tells the gateway (and anyone on the path to it) which token is about to move, what
 * kind of payment it is, whether one or two notes are spent, whether it is a first payment to the
 * recipient, and whether the destination's token account exists. It is therefore sent only for a
 * payment the user has finished specifying, and only after the form has stopped changing: typing an
 * amount or pasting an address does not produce a request per keystroke.
 */

/** How long the form must stay unchanged before a preview asks. */
export const FEE_PREVIEW_DELAY_MS = 700;

export interface PreviewForm {
  /** The amount entered, in base units; zero when empty or not a number. */
  amountAtomic: bigint;
  /** Whether the recipient field holds a complete, valid address. Leave out for a payment that has no recipient field. */
  recipientValid?: boolean;
}

/** True when the form describes a complete payment. */
export function isCompletePayment(form: PreviewForm): boolean {
  return form.amountAtomic > 0n && form.recipientValid !== false;
}

export interface PreviewTimers {
  set(fn: () => void, ms: number): unknown;
  clear(handle: unknown): void;
  defer(fn: () => void): void;
}

const browserTimers: PreviewTimers = {
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
  defer: (fn) => queueMicrotask(fn),
};

/**
 * Schedules one preview for the current state of a form. For an incomplete payment nothing is asked and
 * `clear` removes the preview on show. For a complete one, `ask` runs after `FEE_PREVIEW_DELAY_MS`
 * unless the returned function is called first (the form changed again).
 */
export function scheduleFeePreview(params: {
  complete: boolean;
  ask: () => void;
  clear: () => void;
  timers?: PreviewTimers;
}): () => void {
  const timers = params.timers ?? browserTimers;
  let cancelled = false;
  if (!params.complete) {
    timers.defer(() => {
      if (!cancelled) params.clear();
    });
    return () => {
      cancelled = true;
    };
  }
  const handle = timers.set(() => {
    if (!cancelled) params.ask();
  }, FEE_PREVIEW_DELAY_MS);
  return () => {
    cancelled = true;
    timers.clear(handle);
  };
}
