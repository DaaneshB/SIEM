import { ReactNode, useEffect, useRef, useState } from "react";
import { clsx } from "clsx";
import {
  Activity, Crosshair, Globe2, Grid3x3, HeartPulse, Layers, LayoutDashboard,
  Menu, Moon, Search, Server, ShieldAlert, Sun, X,
} from "lucide-react";
import { RANGES, linkTo, openView, setRange, useRoute } from "@/lib/route";
import { useTheme } from "@/lib/useTheme";
import { AddressSearch } from "@/components/AddressSearch";

export interface ViewDef {
  id: string;
  /** The heading of the page. */
  label: string;
  /** Under the icon in the menu. Left out for a view that is not in it. */
  short?: string;
  icon: ReactNode;
  /** Has a tab of its own on a phone. The others are under "More". */
  tab?: boolean;
}

/**
 * Every view, once. The menu is a narrow bar, and each icon has its name
 * under it: an earlier bar of bare icons had two that pointed at the wrong
 * page, and nobody could tell.
 */
export const VIEWS: ViewDef[] = [
  { id: "overview", label: "Overview", short: "Overview", tab: true, icon: <LayoutDashboard size={20} /> },
  { id: "map", label: "Threat map", short: "Map", tab: true, icon: <Globe2 size={20} /> },
  { id: "feed", label: "Live feed", short: "Live feed", tab: true, icon: <Activity size={20} /> },
  { id: "matrix", label: "ATT&CK matrix", short: "ATT&CK", icon: <Grid3x3 size={20} /> },
  { id: "detections", label: "Detections", short: "Detections", tab: true, icon: <ShieldAlert size={20} /> },
  { id: "correlation", label: "Correlation", short: "Correlation", icon: <Layers size={20} /> },
  { id: "attacker", label: "Attacker", icon: <Crosshair size={20} /> },
  { id: "explorer", label: "Event explorer", short: "Explorer", icon: <Search size={20} /> },
  { id: "sensors", label: "Sensor health", short: "Sensors", icon: <HeartPulse size={20} /> },
  { id: "honeypot", label: "Honeypot", short: "Honeypot", icon: <Server size={20} /> },
];

const MENU = VIEWS.filter((v) => v.short);

/** A link, so a view can be opened in a new tab. */
function ViewLink({ view, current, className, onOpen }: {
  view: ViewDef; current: boolean; className: string; onOpen?: () => void;
}) {
  return (
    <a
      href={linkTo(view.id)}
      aria-current={current ? "page" : undefined}
      onClick={(event) => {
        if (event.ctrlKey || event.metaKey || event.shiftKey) return;
        event.preventDefault();
        openView(view.id);
        onOpen?.();
      }}
      className={clsx("rail-item", current && "rail-item-active", className)}
    >
      {view.icon}
      <span>{view.short}</span>
    </a>
  );
}

export function Shell({ view, children }: { view: string; children: ReactNode }) {
  useRoute();   // The links carry the time range, so they change with it.
  const theme = useTheme();
  const [more, setMore] = useState(false);
  const page = useRef<HTMLElement>(null);
  const current = VIEWS.find((v) => v.id === view) ?? VIEWS[0];

  useEffect(() => { page.current?.scrollTo(0, 0); }, [view]);

  return (
    <div className="flex h-full min-h-0">
      <nav aria-label="Views"
           className="rail hidden md:flex flex-col items-center gap-1 shrink-0 w-[92px] m-5 mr-0 py-4 rounded-3xl overflow-y-auto">
        <ShieldAlert size={30} aria-hidden className="text-white shrink-0 mb-3 mt-1" />
        {MENU.map((v) => (
          <ViewLink key={v.id} view={v} current={v.id === view} className="w-[78px] h-[58px] [@media(max-height:680px)]:h-12 shrink-0" />
        ))}
      </nav>

      <main ref={page} className="flex-1 min-w-0 overflow-y-auto scroll-pt-24 scroll-pb-28 md:scroll-pb-5">
        <header className="sticky top-0 z-10 bg-bg/90 backdrop-blur px-4 md:px-5 py-3 md:py-5 flex items-center gap-3">
          <h1 className="text-[24px] md:text-[28px] font-bold tracking-tight mr-auto truncate">{current.label}</h1>
          <AddressSearch className="hidden md:block flex-1 max-w-[260px]" />
          <RangePicker />
          <ThemeButton theme={theme} className="hidden md:grid" />
        </header>
        <div className="px-4 md:px-5 pb-28 md:pb-5">{children}</div>
      </main>

      <nav aria-label="Views"
           className="rail md:hidden fixed z-20 inset-x-3 bottom-3 flex p-1 rounded-2xl"
           style={{ marginBottom: "env(safe-area-inset-bottom)" }}>
        {MENU.filter((v) => v.tab).map((v) => (
          <ViewLink key={v.id} view={v} current={v.id === view} className="flex-1 min-w-0 h-14 text-[11px] min-[360px]:text-[12px]" />
        ))}
        <button type="button" aria-haspopup="dialog" onClick={() => setMore(true)}
                className={clsx("rail-item flex-1 min-w-0 h-14 text-[11px] min-[360px]:text-[12px]", !current.tab && current.short && "rail-item-active")}>
          <Menu size={20} />
          <span>More</span>
        </button>
      </nav>
      {more && <MoreSheet view={view} theme={theme} onClose={() => setMore(false)} />}
    </div>
  );
}

/** On a phone: the views without a tab, the address search and the theme. */
function MoreSheet({ view, theme, onClose }: {
  view: string; theme: ReturnType<typeof useTheme>; onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  // Closed and only then taken down, so the focus goes back where it was.
  const close = () => dialog.current?.close();
  useEffect(() => {
    if (!dialog.current?.open) dialog.current?.showModal();
    // Nothing would be left to close it with on a wider screen.
    const wide = window.matchMedia("(min-width: 768px)");
    wide.addEventListener("change", close);
    window.addEventListener("hashchange", close);
    return () => {
      wide.removeEventListener("change", close);
      window.removeEventListener("hashchange", close);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <dialog ref={dialog} onClose={onClose} onClick={close} aria-label="More"
            className="flex items-end w-full h-full max-w-none max-h-none m-0 p-0 border-0 bg-black/50 text-ink">
      <div className="w-full min-h-[70dvh] bg-bg rounded-t-3xl p-4 pb-6 flex flex-col gap-4"
           onClick={(event) => event.stopPropagation()}>
        <div className="flex items-center justify-between">
          <h2 className="text-[18px] font-semibold">More</h2>
          <div className="flex gap-2">
            <ThemeButton theme={theme} className="grid" />
            <button type="button" onClick={close} aria-label="Close"
                    className="grid place-items-center w-11 h-11 rounded-xl bg-surface text-muted hover:text-ink">
              <X size={18} />
            </button>
          </div>
        </div>
        <AddressSearch onOpen={close} />
        <div className="rail grid grid-cols-3 gap-1 p-1.5 rounded-2xl">
          {MENU.filter((v) => !v.tab).map((v) => (
            <ViewLink key={v.id} view={v} current={v.id === view} className="h-16" onOpen={close} />
          ))}
        </div>
      </div>
    </dialog>
  );
}

function ThemeButton({ theme: [theme, toggle], className }: {
  theme: ReturnType<typeof useTheme>; className?: string;
}) {
  return (
    <button type="button" onClick={toggle}
            aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            className={clsx("place-items-center w-11 h-11 shrink-0 rounded-xl bg-surface text-muted hover:text-ink", className)}>
      {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
    </button>
  );
}

/** Buttons where they fit, one drop-down where they do not. */
function RangePicker() {
  const { range } = useRoute();
  return (
    <>
      <div role="group" aria-label="Time range" className="hidden lg:flex bg-surface rounded-xl p-0.5 shrink-0">
        {RANGES.map((r) => (
          <button key={r.id} type="button" title={r.label} aria-label={r.label} aria-pressed={r.id === range.id}
                  onClick={() => setRange(r.id)}
                  className={clsx("h-10 min-w-[46px] px-3 rounded-[12px] text-[14px] transition-colors",
                                  r.id === range.id ? "bg-rail text-white" : "text-muted hover:text-ink")}>
            {r.id === "all" ? "All" : r.id}
          </button>
        ))}
      </div>
      <select value={range.id} onChange={(event) => setRange(event.target.value)} aria-label="Time range"
              className="lg:hidden h-11 px-3 rounded-xl bg-surface text-ink text-[14px] shrink-0">
        {RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
      </select>
    </>
  );
}
