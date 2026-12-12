import { ReactNode } from "react";
import { clsx } from "clsx";
import {
  Activity, Crosshair, Globe2, Grid3x3, HeartPulse, Layers,
  Moon, Radar, Search, Server, Sun,
} from "lucide-react";
import { useTheme } from "@/lib/useTheme";

export interface ViewDef {
  id: string;
  label: string;
  group: string;
  icon: ReactNode;
}

/**
 * Nine views in four groups, listed once.
 *
 * There used to be an icon rail beside this panel holding four *group*
 * buttons, each jumping to the first view in its group. Three of the four
 * glyphs were also used as view icons, so the crosshair that reads as
 * "Detections" opened the ATT&CK matrix and the magnifier that reads as
 * "Event explorer" opened Correlation. Two of four icons pointed at the
 * wrong page.
 *
 * The rail is gone rather than re-iconed: it duplicated this panel, which
 * already lists every view with both an icon and a label, and its only
 * behaviour was that misleading jump. One labelled list cannot lie about
 * where it goes.
 */
export const VIEWS: ViewDef[] = [
  { id: "overview", label: "Overview", group: "Monitor", icon: <Activity size={15} /> },
  { id: "map", label: "Threat map", group: "Monitor", icon: <Globe2 size={15} /> },
  { id: "feed", label: "Live feed", group: "Monitor", icon: <Radar size={15} /> },
  { id: "matrix", label: "ATT&CK matrix", group: "Detect", icon: <Grid3x3 size={15} /> },
  { id: "detections", label: "Detections", group: "Detect", icon: <Crosshair size={15} /> },
  { id: "correlation", label: "Correlation", group: "Investigate", icon: <Layers size={15} /> },
  { id: "explorer", label: "Event explorer", group: "Investigate", icon: <Search size={15} /> },
  { id: "sensors", label: "Sensor health", group: "Operate", icon: <HeartPulse size={15} /> },
  { id: "honeypot", label: "Honeypot", group: "Operate", icon: <Server size={15} /> },
];

const GROUP_ORDER = ["Monitor", "Detect", "Investigate", "Operate"];

export function Shell({ view, onView, children }: {
  view: string; onView: (id: string) => void; children: ReactNode;
}) {
  const [theme, toggleTheme] = useTheme();
  const current = VIEWS.find((v) => v.id === view) ?? VIEWS[0];

  return (
    <div className="flex h-full min-h-0">
      <aside className="w-56 shrink-0 bg-surface border-r border-line flex flex-col overflow-y-auto">
        <div className="flex items-center gap-2.5 px-4 pt-4 pb-5">
          <div className="w-8 h-8 rounded-lg bg-accent/15 text-accent grid place-items-center shrink-0">
            <Radar size={17} />
          </div>
          <div className="min-w-0">
            <h1 className="text-[13px] font-semibold leading-tight">SOC platform</h1>
            <p className="text-xxs text-faint leading-tight">Unified view</p>
          </div>
        </div>

        <nav className="flex-1 flex flex-col gap-5 px-2.5">
          {GROUP_ORDER.map((groupId) => (
            <div key={groupId} className="flex flex-col gap-0.5">
              <span className="label px-2 pb-1.5">{groupId}</span>
              {VIEWS.filter((v) => v.group === groupId).map((v) => (
                <button
                  key={v.id}
                  onClick={() => onView(v.id)}
                  aria-current={v.id === view ? "page" : undefined}
                  className={clsx("nav-item", v.id === view && "nav-item-active")}
                >
                  <span className={v.id === view ? "text-accent" : "text-faint"}>
                    {v.icon}
                  </span>
                  {v.label}
                </button>
              ))}
            </div>
          ))}
        </nav>

        <button
          onClick={toggleTheme}
          className="nav-item m-2.5 mt-5"
          aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        >
          <span className="text-faint">
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
          </span>
          {theme === "dark" ? "Light theme" : "Dark theme"}
        </button>
      </aside>

      <main className="flex-1 min-w-0 overflow-y-auto">
        <header className="sticky top-0 z-10 bg-bg/90 backdrop-blur border-b border-line px-6 py-3">
          <h2 className="text-[15px] font-medium">{current.label}</h2>
        </header>
        <div className="p-6">{children}</div>
      </main>
    </div>
  );
}
