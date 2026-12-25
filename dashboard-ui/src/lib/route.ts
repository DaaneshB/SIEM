import { useSyncExternalStore } from "react";

/**
 * Where the reader is: which view, its parameters, and the time range.
 *
 * All three live in the URL fragment, `#/events?src_ip=192.0.2.1&range=7d`,
 * so a reload or a pasted link shows the same thing. This file is the only
 * one that reads or writes it. No router dependency for eight panes.
 */

export interface Range {
  id: string;
  label: string;
  /** Completes "Nothing ...". */
  phrase: string;
  /** Minutes, as the API's `window` takes it. Undefined is no limit. */
  window?: number;
}

export const RANGES: Range[] = [
  { id: "1h", label: "1 hour", phrase: "in the last hour", window: 60 },
  { id: "24h", label: "24 hours", phrase: "in the last 24 hours", window: 1440 },
  { id: "7d", label: "7 days", phrase: "in the last 7 days", window: 10_080 },
  { id: "30d", label: "30 days", phrase: "in the last 30 days", window: 43_200 },
  // The bundled samples are months old, and so is anything kept past 30 days.
  { id: "all", label: "All time", phrase: "in the store" },
];
const DEFAULT = RANGES[1];

export interface Route {
  view: string;
  params: URLSearchParams;
  range: Range;
}

/** Views that became part of another one, so that old bookmarks still work. */
const MOVED: Record<string, { view: string; params?: Record<string, string> }> = {
  feed: { view: "events", params: { tab: "all", live: "1" } },
  explorer: { view: "events", params: { tab: "all" } },
  detections: { view: "events" },
  correlation: { view: "attackers" },
};

function parse(hash: string): Route {
  const [name, query = ""] = hash.replace(/^#\/?/, "").split("?");
  const { view, params: added = {} } = Object.hasOwn(MOVED, name) ? MOVED[name] : { view: name };
  const params = new URLSearchParams(query);
  Object.entries(added).forEach(([key, value]) => params.set(key, value));
  const range = RANGES.find((r) => r.id === params.get("range")) ?? DEFAULT;
  params.delete("range");
  return { view, params, range };
}

// Held here and not read back from `location`, because a preview build can
// run in a sandboxed frame where setting the fragment does nothing. The
// preview harness names its first view on `window` for the same reason.
let current = parse(
  import.meta.env.VITE_MOCK
    ? (window as unknown as { __SOC_VIEW?: string }).__SOC_VIEW ?? window.location.hash
    : window.location.hash,
);
const listeners = new Set<() => void>();

function show(route: Route) {
  current = route;
  listeners.forEach((listener) => listener());
}

window.addEventListener("hashchange", () => show(parse(window.location.hash)));

function write({ view, params, range }: Route): string {
  const query = new URLSearchParams(params);
  // The default is left out, so ordinary links stay short.
  if (range !== DEFAULT) query.set("range", range.id);
  const text = query.toString();
  return `#/${view}${text ? `?${text}` : ""}`;
}

function go(view: string, params: URLSearchParams, range: Range, replace = false) {
  const route = { view, params, range };
  show(route);
  const hash = write(route);
  if (replace) window.history.replaceState(null, "", hash);
  else window.location.hash = hash;
}

/** What `openView` would open, as an `href`. */
export function linkTo(view: string, params: Record<string, string> = {}): string {
  return write({ view, params: new URLSearchParams(params), range: current.range });
}

/** Open a view. The time range comes along. */
export function openView(view: string, params: Record<string, string> = {}) {
  go(view, new URLSearchParams(params), current.range);
}

function changed(changes: Record<string, string>): URLSearchParams {
  const params = new URLSearchParams(current.params);
  for (const [name, value] of Object.entries(changes)) {
    if (value) params.set(name, value);
    else params.delete(name);
  }
  return params;
}

/** Set or, with an empty value, clear some of the view's own filters. Leaves
 * no step in the history: Back goes to the page before, not through each of
 * them. */
export function setParams(changes: Record<string, string>) {
  go(current.view, changed(changes), current.range, true);
}

/** Change the time range and stay on the page. It replaces the exact period
 * that a click on a chart asked for. */
export function setRange(id: string) {
  go(current.view, changed({ since_ms: "", until_ms: "" }), RANGES.find((r) => r.id === id) ?? DEFAULT);
}

export function useRoute(): Route {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    () => current,
  );
}
