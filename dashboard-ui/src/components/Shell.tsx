import { ReactNode, useEffect, useRef, useState } from "react";
import { clsx } from "clsx";
import {
  Activity, Crosshair, Globe2, Grid3x3, HeartPulse, Layers,
  Menu, Moon, Radar, Search, Server, Sun, X,
} from "lucide-react";
import { RANGES, openView, setRange, useRoute } from "@/lib/route";
import { useTheme } from "@/lib/useTheme";

export interface ViewDef {
  id: string;
  label: string;
  /** Left out for a view that is not in the menu. */
  group?: string;
  icon: ReactNode;
}

/**
 * Nine views in four groups, and one that is opened by clicking an address,
 * listed once.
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
  { id: "attacker", label: "Attacker", icon: <Crosshair size={15} /> },
  { id: "explorer", label: "Event explorer", group: "Investigate", icon: <Search size={15} /> },
  { id: "sensors", label: "Sensor health", group: "Operate", icon: <HeartPulse size={15} /> },
  { id: "honeypot", label: "Honeypot", group: "Operate", icon: <Server size={15} /> },
];

const GROUP_ORDER = ["Monitor", "Detect", "Investigate", "Operate"];

export function Shell({ view, children }: { view: string; children: ReactNode }) {
  const { range } = useRoute();
  const [theme, toggleTheme] = useTheme();
  // Below `md` the list of views slides over the page instead of standing
  // beside it, where it took more than half of a phone's width.
  const [menuOpen, setMenuOpen] = useState(false);
  const current = VIEWS.find((v) => v.id === view) ?? VIEWS[0];

  const menu = useRef<HTMLElement>(null);
  const page = useRef<HTMLElement>(null);
  const opener = useRef<HTMLButtonElement>(null);

  // Open, the menu is the only thing on screen that can be used; closed,
  // focus goes back to the button that opened it.
  useEffect(() => {
    if (!menuOpen) return;
    const main = page.current;
    const button = opener.current;
    const close = () => setMenuOpen(false);
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") close(); };
    const wide = window.matchMedia("(min-width: 768px)");
    if (main) main.inert = true;
    // The attacker page is not in the menu, so there is no current one then.
    (menu.current?.querySelector<HTMLElement>("[aria-current]")
      ?? menu.current?.querySelector<HTMLElement>("nav button"))?.focus();
    window.addEventListener("keydown", onKey);
    window.addEventListener("hashchange", close);
    wide.addEventListener("change", close);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("hashchange", close);
      wide.removeEventListener("change", close);
      if (main) main.inert = false;
      button?.focus();
    };
  }, [menuOpen]);

  return (
    <div className="flex h-full min-h-0">
      {menuOpen && (
        <div className="fixed inset-0 z-20 bg-black/40 md:hidden"
             onClick={() => setMenuOpen(false)} />
      )}
      <aside id="views"
             ref={menu}
             {...(menuOpen ? { role: "dialog", "aria-modal": true, "aria-label": "Views" } : {})}
             className={clsx(
               "w-56 shrink-0 bg-surface border-r border-line flex-col overflow-y-auto",
               "fixed inset-y-0 left-0 z-30 md:static md:flex",
               menuOpen ? "flex" : "hidden",
             )}>
        <div className="flex items-center gap-2.5 px-4 pt-4 pb-5">
          <div className="w-8 h-8 rounded-lg bg-accent/15 text-accent grid place-items-center shrink-0">
            <Radar size={17} />
          </div>
          <div className="min-w-0">
            <h1 className="text-[13px] font-semibold leading-tight">SOC platform</h1>
            <p className="text-xxs text-faint leading-tight">Unified view</p>
          </div>
          <button
            onClick={() => setMenuOpen(false)}
            aria-label="Close menu"
            className="md:hidden ml-auto -my-2 -mr-2 grid place-items-center w-11 h-11 rounded-lg text-muted hover:bg-raised hover:text-ink"
          >
            <X size={18} />
          </button>
        </div>

        <nav className="flex-1 flex flex-col gap-5 px-2.5">
          {GROUP_ORDER.map((groupId) => (
            <div key={groupId} className="flex flex-col gap-0.5">
              <span className="label px-2 pb-1.5">{groupId}</span>
              {VIEWS.filter((v) => v.group === groupId).map((v) => (
                <button
                  key={v.id}
                  onClick={() => { setMenuOpen(false); openView(v.id); }}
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

      <main ref={page} className="flex-1 min-w-0 overflow-y-auto">
        <header className="sticky top-0 z-10 bg-bg/90 backdrop-blur border-b border-line px-4 md:px-6 py-3 flex items-center gap-3">
          <button
            ref={opener}
            onClick={() => setMenuOpen(true)}
            aria-label="Open menu"
            aria-expanded={menuOpen}
            aria-controls="views"
            className="md:hidden grid place-items-center w-11 h-11 -my-2.5 -ml-2.5 rounded-lg text-muted hover:bg-raised hover:text-ink"
          >
            <Menu size={18} />
          </button>
          <h2 className="text-[15px] font-medium">{current.label}</h2>
          <select
            value={range.id}
            onChange={(event) => setRange(event.target.value)}
            aria-label="Time range"
            className="input ml-auto min-w-0 h-11 md:h-auto -my-2 md:-my-1"
          >
            {RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
          </select>
        </header>
        <div className="p-4 md:p-6">{children}</div>
      </main>
    </div>
  );
}
