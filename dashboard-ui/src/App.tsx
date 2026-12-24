import { ComponentType, lazy, Suspense } from "react";
import { Shell, VIEWS } from "@/components/Shell";
import { useRoute } from "@/lib/route";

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
  attacker: lazy(() => import("@/views/Attacker").then((m) => ({ default: m.Attacker }))),
  explorer: lazy(() => import("@/views/Explorer").then((m) => ({ default: m.Explorer }))),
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
        <Pane />
      </Suspense>
    </Shell>
  );
}
