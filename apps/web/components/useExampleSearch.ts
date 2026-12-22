"use client";

import { useSyncExternalStore } from "react";

const exampleSections = {
  example: "use-cases",
  disclosure: "prove-holdings",
  swap: "defi-primitives",
  fee: "",
  with: "",
} as const;

// Paint every selection immediately. Coalesce URL changes while an arrow key
// is held down, since WebKit limits the number of history writes per page.
const WRITE_INTERVAL_MS = 300;
let lastWrite = -Infinity;
let pending: URL | undefined;
let timer: number | undefined;

function clearPending() {
  window.clearTimeout(timer);
  timer = undefined;
  pending = undefined;
}

function saveSelection() {
  const url = pending;
  clearPending();
  if (!url || url.pathname !== window.location.pathname || url.href === window.location.href) return;
  const step = window.history.state?.audrenStep;
  const audrenStep = step?.example === (url.searchParams.get("example") ?? "pay") ? step : null;
  window.history.replaceState({ audrenStep }, "", url);
  lastWrite = performance.now();
}

function subscribeToHistory(update: () => void) {
  function restoreSelection() {
    clearPending();
    update();
  }
  // Commit the last selection to this entry before a link creates a new one.
  function beforeLink(event: MouseEvent) {
    if (pending && event.target instanceof Element && event.target.closest("a")) saveSelection();
  }
  document.addEventListener("click", beforeLink, true);
  window.addEventListener("popstate", restoreSelection);
  window.addEventListener("pagehide", saveSelection);
  window.addEventListener("audren:example", update);
  return () => {
    clearPending();
    document.removeEventListener("click", beforeLink, true);
    window.removeEventListener("popstate", restoreSelection);
    window.removeEventListener("pagehide", saveSelection);
    window.removeEventListener("audren:example", update);
  };
}

export function chooseExample(param: keyof typeof exampleSections, id: string) {
  const url = new URL(pending ?? window.location.href);
  url.searchParams.set(param, id);
  url.hash = exampleSections[param];
  pending = url;
  const remaining = lastWrite + WRITE_INTERVAL_MS - performance.now();
  if (remaining <= 0) saveSelection();
  else timer ??= window.setTimeout(saveSelection, remaining);
  window.dispatchEvent(new Event("audren:example"));
}

export function useExampleSearch() {
  // A static export cannot read the visitor's query. Distinguish that first
  // render from a ready page with no parameters, whose search is "".
  return useSyncExternalStore(subscribeToHistory, () => pending?.search ?? window.location.search, () => undefined);
}
