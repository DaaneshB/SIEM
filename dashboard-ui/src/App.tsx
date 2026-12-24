import { ComponentType, lazy, Suspense, useEffect, useState } from "react";
import { Shell, VIEWS } from "@/components/Shell";

// Every pane is split, Overview included. Keeping Overview eager would pull
// recharts into the entry chunk and defeat the point: the shell is then
// 570 kB before anything is drawn, even for someone who opens the event
// explorer, which has no charts at all.
const PANES: Record<string, ComponentType> = {
  overview: lazy(() => import("@/views/Overview").then((m) => ({ default: m.Overview }))),
  map: lazy(() => import("@/views/ThreatMap").then((m) => ({ default: m.ThreatMap }))),
  feed: lazy(() => import("@/views/LiveFeed").then((m) => ({ default: m.LiveFeed }))),
  matrix: lazy(() => import("@/views/Matrix").then((m) => ({ default: m.Matrix }))),
  detections: lazy(() => import("@/views/Detections").then((m) => ({ default: m.Detections }))),
  correlation: lazy(() => import("@/views/Correlation").then((m) => ({ default: m.Correlation }))),
  explorer: lazy(() => import("@/views/Explorer").then((m) => ({ default: m.Explorer }))),
  sensors: lazy(() => import("@/views/Sensors").then((m) => ({ default: m.Sensors }))),
  honeypot: lazy(() => import("@/views/Honeypot").then((m) => ({ default: m.Honeypot }))),
};

/**
 * The hash is the route. No router dependency for nine panes, and it means
 * a view someone is watching survives a reload -- which matters when the
 * reload is because the collector restarted.
 */
/** Parse `#/explorer?src_ip=1.2.3.4` into its view id and query.
 *
 * Without this the drill-down links from Correlation and Honeypot would
 * match no view id and silently fall back to Overview -- a click that
 * appears to do nothing, which is worse than no link at all.
 */
export function parseHash(hash: string): { view: string; params: URLSearchParams } {
  const raw = hash.replace(/^#\/?/, "");
  const [id, query = ""] = raw.split("?");
  return { view: id, params: new URLSearchParams(query) };
}

function viewFromHash(): string {
  // Preview builds render inside a sandboxed frame where setting the
  // fragment is a no-op, so the harness names the view on `window` instead.
  // The branch is compiled out of a normal build.
  // Consumed ONCE. Returning it on every call made it beat the hash on
  // every navigation: a click set the hash, `hashchange` fired, this handed
  // back the harness's view again, and the app snapped straight back to it.
  // A second click on the same item then appeared to work, because setting
  // an unchanged hash fires no event at all -- which is exactly the
  // one-click-wrong, two-clicks-right behaviour that got reported.
  if (import.meta.env.VITE_MOCK) {
    const host = window as unknown as { __SOC_VIEW?: string };
    const forced = host.__SOC_VIEW;
    host.__SOC_VIEW = undefined;
    if (forced && VIEWS.some((v) => v.id === forced)) return forced;
  }
  const { view } = parseHash(window.location.hash);
  return VIEWS.some((v) => v.id === view) ? view : "overview";
}

export default function App() {
  const [view, setView] = useState(viewFromHash);

  useEffect(() => {
    const onHash = () => setView(viewFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const go = (id: string) => {
    window.location.hash = `/${id}`;
    setView(id);
  };

  const Pane = PANES[view] ?? PANES.overview;
  return (
    <Shell view={view} onView={go}>
      <Suspense fallback={<p className="text-[13px] text-faint py-10 text-center">Loading view…</p>}>
        <Pane />
      </Suspense>
    </Shell>
  );
}
