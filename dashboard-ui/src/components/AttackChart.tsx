import { KeyboardEvent, MouseEvent, ReactNode, useRef, useState } from "react";
import { clsx } from "clsx";
import { Area, CartesianGrid, ComposedChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { openBar } from "@/lib/events";
import { compact } from "@/lib/format";
import { movementAllowed, useEntrance } from "@/lib/motion";
import { noHover } from "@/lib/touch";
import { Count } from "@/components/ui";

/** The kinds of alert, from the axis up: what matters most has the flat
 * baseline. */
export const KINDS = [
  { key: "high", label: "High and critical", color: "rgb(var(--danger))", swatch: "bg-danger", fill: [0.95, 0.5] },
  { key: "other", label: "Other alerts", color: "rgb(var(--accent))", swatch: "bg-accent", fill: [0.85, 0.35] },
  { key: "scans", label: "Routine scans", color: "rgb(var(--scan))", swatch: "bg-scan", fill: [0.45, 0.05] },
] as const;
export const NO_ALERT = {
  key: "none", label: "No alert", color: "rgb(var(--faint))", swatch: "bg-faint", fill: [0.35, 0.05],
} as const;

type Series = (typeof KINDS)[number] | typeof NO_ALERT;
export type Bar = { bucket_ms: number } & Partial<Record<Series["key"], number>>;
/** Every bar of a time range, empty ones too. */
export interface Bars<B extends Bar> {
  /** Where the time range began, which can be inside the first bar. */
  since_ms: number;
  bucket_seconds: number;
  timeline: B[];
}

/** Names a line that the tooltip leaves out: its area is there already. */
const EDGE = "edge";

/** The top of one kind's area at bucket `i`. Null away from its alerts. */
function edge(bars: Bar[], i: number, kind: number, shown: readonly Series[]): number | null {
  const { key } = shown[kind];
  if (![i - 1, i, i + 1].some((at) => (bars[at]?.[key] ?? 0) > 0)) return null;
  return shown.slice(0, kind + 1).reduce((sum, s) => sum + (bars[i][s.key] ?? 0), 0);
}


/**
 * Opens the events of a bar in a chart over time, with the filters that
 * `filtersFor` gives, if any: by a click, or by the arrow keys and Enter. On a
 * touch screen the first tap only shows the numbers, and a second one on the
 * same bar opens it.
 */
export function useBars<B extends Bar>(data: Bars<B>, filtersFor: (bar: B) => Record<string, string> | false) {
  const at = useRef<number>();
  const open = (index: number | undefined) => {
    const bar = index === undefined ? undefined : data.timeline[index];
    const filters = bar && filtersFor(bar);
    if (!bar || !filters) return;
    openBar({ from: bar.bucket_ms, seconds: data.bucket_seconds, last: index === data.timeline.length - 1 },
            data.since_ms, filters);
  };
  type At = { activeTooltipIndex?: number } | null;
  const [tapped, setTapped] = useState<number>();
  return {
    // Stays after a tap. A mouse shows and hides it by itself.
    tip: { active: tapped === undefined ? undefined : true, isAnimationActive: movementAllowed() },
    chart: {
      // The arrow keys. On a touch screen it would move the numbers to the
      // first bar at every tap.
      accessibilityLayer: !noHover(), className: "cursor-pointer",
      onMouseMove: (state: At) => { at.current = state?.activeTooltipIndex; },
      onClick: (state: At) => {
        const index = state?.activeTooltipIndex;
        if (tapped === index || !noHover()) open(index);
        else setTapped(index);
      },
    },
    frame: {
      role: "group",
      // A press would focus the chart, which moves the numbers to the first bar.
      onMouseDown: (event: MouseEvent) => event.preventDefault(),
      onKeyDown: (event: KeyboardEvent) => { if (event.key === "Enter") open(at.current); },
    },
  };
}

/** Events over time, one kind upon the other. A click opens those of a bar.
 * `label` says in words what the chart shows. */
export function AttackChart<B extends Bar>({ data, shown, filtersFor, label }: {
  data: Bars<B>; shown: readonly Series[]; label: string;
  filtersFor: (bar: B) => Record<string, string> | false;
}) {
  const entering = useEntrance();
  const bars: Bar[] = data.timeline;
  // In the rows, not worked out by the chart: at a refresh it still asks about
  // the rows from before.
  const rows = bars.map((bar, i) => ({
    ...bar, ...Object.fromEntries(shown.map((s, kind) => [`${s.key}-edge`, edge(bars, i, kind, shown)])),
  }));
  // A time of day names nothing once the chart covers more than a day, and
  // over a few days the date alone repeats.
  const days = (bars.length * data.bucket_seconds) / 86_400;
  const tick = (ms: number) => new Date(ms).toLocaleString([], {
    ...(days > 1.5 && { month: "short", day: "numeric" }),
    ...(days < 10 && { hour: "2-digit", minute: "2-digit", hour12: false }),
  });
  const { chart, frame, tip } = useBars(data, filtersFor);

  return (
    <div {...frame} className="h-56 md:h-72 lg:h-80"
         aria-label={`${label} Arrow keys choose a period, Enter opens it.`}>
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={rows} margin={{ top: 4, right: 4, bottom: 0, left: -16 }}
                       {...chart}>
          <defs>
            {shown.map((s) => (
              <linearGradient key={s.key} id={`fill-${s.key}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0" stopColor={s.color} stopOpacity={s.fill[0]} />
                <stop offset="1" stopColor={s.color} stopOpacity={s.fill[1]} />
              </linearGradient>
            ))}
          </defs>
          <CartesianGrid vertical={false} stroke="rgb(var(--line))" />
          <XAxis dataKey="bucket_ms" tickFormatter={tick} minTickGap={36} tickLine={false} axisLine={false}
                 scale="point" tick={{ fontSize: 12, fill: "rgb(var(--muted))" }} />
          <YAxis allowDecimals={false} tickFormatter={compact} tickLine={false} axisLine={false}
                 tick={{ fontSize: 12, fill: "rgb(var(--muted))" }} />
          <Tooltip cursor={{ stroke: "rgb(var(--muted))" }} {...tip}
                   content={<BucketTip seconds={data.bucket_seconds} />} />
          {/* monotoneX: a smooth line that never dips below the counts
              it joins, so none of it is under zero. */}
          {shown.map((s) => (
            <Area key={s.key} dataKey={s.key} name={s.label} stackId="alerts" type="monotoneX"
                  stroke="none" fill={`url(#fill-${s.key})`} color={s.color} activeDot={false}
                  isAnimationActive={entering} animationDuration={700} />
          ))}
          {/* The edges apart from the areas, the most serious last and
              so on top, and none where a kind has no alert. As strokes
              of the areas, the scans' line covered a spike of red. */}
          {[...shown].reverse().map((s) => (
            <Line key={`${s.key}-edge`} type="monotoneX" stroke={s.color} strokeWidth={2} name={EDGE}
                  dataKey={`${s.key}-edge`}
                  dot={bars.length < 3} activeDot={false} isAnimationActive={false} />
          ))}
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}

/** A chart, and beside it its numbers, above it where it is narrow. */
export function ChartWithNumbers({ title, chart, children }: { title: string; chart: ReactNode; children: ReactNode }) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_230px] gap-x-8 gap-y-5">
      <div className="min-w-0 order-2 lg:order-1">
        <h2 className="sr-only lg:not-sr-only lg:mb-4 text-[18px] font-semibold">{title}</h2>
        {chart}
      </div>
      <div className="order-1 lg:order-2 grid grid-cols-2 lg:grid-cols-1 gap-x-4 gap-y-4 lg:content-between">
        {children}
      </div>
    </div>
  );
}

/** How many there are of one kind, which also says what its colour means. */
export function SeriesNumber({ series, n, note, big = false, off = false }: {
  series: { label: string; swatch?: string }; n: number; note?: string; big?: boolean; off?: boolean;
}) {
  return (
    <>
      <span className="flex items-center gap-2 text-[14px] text-muted">
        {series.swatch && <span className={clsx("w-2.5 h-2.5 rounded-[3px] shrink-0", off ? "bg-line" : series.swatch)} />}
        <span className={clsx(off && "line-through")}>{series.label}</span>
      </span>
      <span className={clsx("block font-bold tracking-tight leading-tight tabular-nums",
                            big ? "text-[46px] lg:text-[52px]" : "text-[28px]")}>
        <Count n={n} />
      </span>
      {note && <span className="block text-xxs text-muted">{note}</span>}
    </>
  );
}

export function BucketTip({ active, payload, seconds }: {
  active?: boolean; seconds: number;
  payload?: { name: string; value: number; color: string; payload: { bucket_ms: number } }[];
}) {
  if (!active || !payload?.length) return null;
  const from = payload[0].payload.bucket_ms;
  const kinds = payload.filter((p) => p.name !== EDGE);
  const short = (ms: number) => new Date(ms).toLocaleString([], {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
  return (
    <div className="rounded-xl border border-line bg-surface px-3 py-2 text-xxs shadow-lg">
      <p className="text-muted mb-1">{short(from)} to {short(from + seconds * 1000)}</p>
      {kinds.map((p) => (
        <p key={p.name} className="flex items-center gap-1.5 tabular-nums">
          <span className="w-2 h-2 rounded-sm" style={{ background: [...KINDS, NO_ALERT].find((s) => s.label === p.name)?.color ?? p.color }} />
          {p.name}<span className="ml-auto pl-3 font-medium">{p.value.toLocaleString()}</span>
        </p>
      ))}
      {kinds.some((p) => p.value > 0) && <p className="text-muted mt-1">{noHover() ? "Tap again" : "Click"} to see them</p>}
    </div>
  );
}
