import { ComponentType, lazy, Suspense } from "react";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { Shell, VIEWS } from "@/components/Shell";
import { useRoute } from "@/lib/route";

// Every pane is split, Overview included. Keeping Overview eager would pull
// recharts into the entry chunk and defeat the point: the shell is then
// 570 kB before anything is drawn, even for someone who opens the events,
// which have no charts at all.
const PANES: Record<string, ComponentType> = {
  overview: lazy(() => import("@/views/Overview").then((m) => ({ default: m.Overview }))),
  map: lazy(() => import("@/views/Map").then((m) => ({ default: m.WorldMap }))),
  events: lazy(() => import("@/views/Events").then((m) => ({ default: m.Events }))),
  matrix: lazy(() => import("@/views/Matrix").then((m) => ({ default: m.Matrix }))),
  attackers: lazy(() => import("@/views/Attackers").then((m) => ({ default: m.Attackers }))),
  attacker: lazy(() => import("@/views/Attacker").then((m) => ({ default: m.Attacker }))),
  sensors: lazy(() => import("@/views/Sensors").then((m) => ({ default: m.Sensors }))),
  honeypot: lazy(() => import("@/views/Honeypot").then((m) => ({ default: m.Honeypot }))),
};

export default function App() {
  const route = useRoute();
  const view = VIEWS.some((v) => v.id === route.view) ? route.view : "overview";
  const Pane = PANES[view];
  return (
    <Shell view={view}>
      <Suspense fallback={<p className="text-[13px] text-faint py-10 text-center">Loading view…</p>}>
        <ErrorBoundary key={view}><Pane /></ErrorBoundary>
      </Suspense>
    </Shell>
  );
}
