import { Dispatch, KeyboardEvent, MouseEvent, ReactNode, SetStateAction, useRef, useState } from "react";
import { clsx } from "clsx";
import { TriangleAlert } from "lucide-react";
import {
  Area, Bar, BarChart, CartesianGrid, ComposedChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { api, EventRow, GeoTotals, OverviewData, SensorHealth, SourceRow } from "@/lib/api";
import { openBar } from "@/lib/events";
import { compact, count, dateTimeOf, sinceOf } from "@/lib/format";
import { movementAllowed, useEntrance } from "@/lib/motion";
import { linkTo, Range, useRoute } from "@/lib/route";
import { sensorLabel } from "@/lib/sensors";
import { useRangePoll } from "@/lib/usePoll";
import { Address } from "@/components/Address";
import { AlertTable } from "@/components/AlertTable";
import { BarRow, Card, Count, State } from "@/components/ui";

const NEWEST = 8;
/** Rows in the two ranked cards and in the list of new addresses. */
const RANKED = 5;

/** What needs attention now, the most urgent first. */
export function Overview() {
  const { range } = useRoute();
  // Here and not in the chart, which is taken down when the range changes.
  const [hidden, setHidden] = useState<string[]>([]);
  const { data, error, loading } = useRangePoll<OverviewData>(api.overview, 10000);
  const newest = useRangePoll<EventRow[]>(
    (window) => api.events({ min_severity: 4, alerts_only: 1, limit: NEWEST, window }), 10000);
  const geo = useRangePoll<GeoTotals>((window) => api.geo({ window }), 30000);
  const countries = [...(geo.data?.countries ?? [])]
    .sort((a, b) => b.alerts - a.alerts || b.events - a.events).slice(0, RANKED);
  // Ranked by the serious alerts, as long as there are any.
  const attackers = (data?.top_sources ?? []).slice(0, RANKED);
  const by = attackers[0]?.high ? "high" : "alerts";
  const state = { loading: loading && !data, error: data ? null : error };

  return (
    <div className="flex flex-col gap-5">
      <SensorProblems />

      {data && error && (
        <p className="text-[13px] text-danger">Could not refresh, so these numbers are old: {error}</p>
      )}
      <State {...state}>
        {data && <Attacks key={range.id} data={data} range={range} hidden={hidden} setHidden={setHidden} />}
      </State>

      <div className="max-md:order-2 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
        <Card title="Intrusion prevention" className="md:max-xl:col-span-2">
          <State {...state}>{data && <Ips data={data} phrase={range.phrase} />}</State>
        </Card>
        <Card title="Top attackers" action={<More href={linkTo("attackers")}>All attackers</More>}>
          <State {...state} empty={attackers.length === 0} emptyText={`No address caused an alert ${range.phrase}`}>
            <p className="text-xxs text-muted -mt-2 mb-3">By {by === "high" ? "high and critical alerts" : "alerts"}</p>
            <div className="flex flex-col gap-3.5">
              {attackers.map((s) => (
                <BarRow key={s.src_ip} label={<Address ip={s.src_ip} />} value={s[by]}
                        max={attackers[0][by]} suffix={count(s[by])}
                        tone={by === "high" ? "bg-danger" : "bg-accent"} />
              ))}
            </div>
            <OfAll shown={attackers.length} all={attackers[0]?.total ?? 0} />
          </State>
        </Card>
        <Card title="Top countries" action={<More href={linkTo("map")}>Open map</More>}>
          <State loading={geo.loading && !geo.data} error={geo.data ? null : geo.error}
                 empty={countries.length === 0}
                 emptyText={geo.data?.available === false ? "No geolocation database loaded"
                   : geo.data?.scopes.length ? `No address could be placed in a country ${range.phrase}`
                   : undefined}>
            <div className="flex flex-col gap-3.5">
              {countries.map((c) => (
                <BarRow key={c.code} value={c.alerts} max={countries[0].alerts} suffix={count(c.alerts)}
                        tone="bg-accent" label={
                          <a href={linkTo("map", { country: c.code })} className="hover:underline">{c.name}</a>
                        } />
              ))}
            </div>
            <OfAll shown={countries.length} all={geo.data?.countries.length ?? 0} first="most alerts" />
            {geo.data && geo.error && (
              <p className="mt-3 text-xxs text-danger">Could not refresh, so this is old: {geo.error}</p>
            )}
          </State>
        </Card>
      </div>

      {/* On a phone the alerts come right after the chart, before the cards. */}
      <div className="max-md:contents grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_300px] gap-5 items-start">
        <Card title="Newest high and critical alerts" className="max-md:order-1" action={
          <More href={linkTo("events")}>All alerts</More>
        }>
          <AlertTable rows={newest.data ?? []} error={newest.error}
                      loading={newest.loading && !newest.data}
                      emptyText={`No high or critical alert ${range.phrase}`} />
        </Card>
        <Card title="New addresses" className="max-md:order-3">
          <State {...state} empty={!data?.new_sources?.length}
                 emptyText={data?.new_sources
                   ? `No new address ${range.phrase}`
                   : "Nothing older is stored, so there is no telling which are new"}>
            <NewSources rows={data?.new_sources ?? []} />
          </State>
        </Card>
      </div>
    </div>
  );
}

/** Such as "+24% vs the 24 hours before". */
function change(now: number, before: number | undefined, range: Range): string {
  if (!range.window) return "Over everything stored";
  const period = `the ${range.label.replace(/^1 /, "")} before`;
  if (before === undefined) return `No full record of ${period}`;
  if (before === 0) return now === 0 ? `None in ${period} either` : `None in ${period}`;
  if (now === before) return `Same as ${period}`;
  // Only none at all is 100% fewer.
  const percent = Math.max(Math.round((100 * (now - before)) / before), now ? -99 : -100);
  if (percent === 0) return `About the same as ${period}`;
  // Past a doubling a percentage is harder to read than the two numbers.
  if (percent > 100) return `Up from ${compact(before)} in ${period}`;
  return `${percent > 0 ? "+" : "\u2212"}${Math.abs(percent)}% vs ${period}`;
}

function More({ href, children }: { href: string; children: ReactNode }) {
  return <a href={href} className="text-[13px] text-link hover:underline max-md:py-3 max-md:-my-3">{children}</a>;
}

/** What a sensor said about itself, which starts in lower case. */
function sentence(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** What is wrong with a sensor, or null. */
function problemOf(s: SensorHealth): string | null {
  const heard = `Last heard from ${sinceOf(s.silent_seconds)}.`;
  switch (s.status) {
    case "healthy": return null;
    case "down": return `is down. ${s.detail ?? heard}`;
    case "degraded": return `has a problem. ${s.detail ? sentence(s.detail) : heard}`;
    // The collector knows why. For the others the detail is their last check,
    // which may well have been good.
    case "unreachable":
      return `cannot be reached. ${(s.sensor === "collector" && s.detail) || heard}`;
    // One that is checked is stale when the checks stop, even if it still talks.
    case "stale":
      return s.detail && s.sensor !== "collector" ? "has not been checked lately." : `is silent. ${heard}`;
    case "quiet": return "works, but has had no traffic for 12 hours.";
    default: return "has never reported.";
  }
}

const MILD: SensorHealth["status"][] = ["degraded", "quiet"];

/** Only there when something is wrong, or when the answer is not known. */
function SensorProblems() {
  const { data, error } = useRangePoll((window) => api.health(window), 10000);
  const ill = (data?.sensors ?? []).flatMap((s) => {
    const problem = problemOf(s);
    return problem ? [{ ...s, problem }] : [];
  });
  const none = data?.sensors.length === 0;
  const mild = !error && !none && ill.every((s) => MILD.includes(s.status));
  if (!error && !none && ill.length === 0) return null;
  return (
    <section aria-label="Sensor problems" className={clsx("rounded-2xl px-5 py-3.5 flex flex-col gap-2", mild ? "bg-warn/15" : "bg-danger/15")}>
      {error && <p className="text-[14px]">Could not check the sensors: {error}</p>}
      {none && <p className="text-[14px]">No sensor has reported yet.</p>}
      {ill.map((s) => (
        <p key={s.sensor} className="flex items-start gap-3 text-[14px] min-w-0">
          <TriangleAlert size={18} aria-hidden
                         className={clsx("mt-0.5 shrink-0", MILD.includes(s.status) ? "text-warn" : "text-danger")} />
          <span className="min-w-0 break-words">
            <a href={linkTo("sensors")} className="font-semibold underline underline-offset-2 max-md:py-2">{sensorLabel(s.sensor)}</a>
            {" "}{s.problem}
          </span>
        </p>
      ))}
    </section>
  );
}

/** From the axis up: what matters most has the flat baseline. */
const SERIES = [
  { key: "high", label: "High and critical", color: "rgb(var(--danger))", swatch: "bg-danger", fill: [0.95, 0.5] },
  { key: "other", label: "Other alerts", color: "rgb(var(--accent))", swatch: "bg-accent", fill: [0.85, 0.35] },
  { key: "scans", label: "Routine scans", color: "rgb(var(--scan))", swatch: "bg-scan", fill: [0.45, 0.05] },
] as const;

type Bucket = OverviewData["timeline"][number];
type Series = (typeof SERIES)[number];
/** Names a line that the tooltip leaves out: its area is there already. */
const EDGE = "edge";

/** The top of one kind's area at bucket `i`. Null away from its alerts. */
function edge(bars: Bucket[], i: number, kind: number, shown: Series[]): number | null {
  const { key } = shown[kind];
  if (![i - 1, i, i + 1].some((at) => bars[at]?.[key] > 0)) return null;
  return shown.slice(0, kind + 1).reduce((sum, s) => sum + bars[i][s.key], 0);
}

const NO_HOVER = "(hover: none)";

/**
 * Opens the events of a bar in a chart over time, with the filters that
 * `filtersFor` gives, if any: by a click, or by the arrow keys and Enter. On a
 * touch screen the first tap only shows the numbers, and a second one on the
 * same bar opens it.
 */
function useBars(data: OverviewData, filtersFor: (bar: Bucket) => Record<string, string> | false) {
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
      accessibilityLayer: !window.matchMedia(NO_HOVER).matches, className: "cursor-pointer",
      onMouseMove: (state: At) => { at.current = state?.activeTooltipIndex; },
      onClick: (state: At) => {
        const index = state?.activeTooltipIndex;
        if (tapped === index || !window.matchMedia(NO_HOVER).matches) open(index);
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

/** The chart, and beside it the numbers, which are its legend too. */
function Attacks({ data, range, hidden, setHidden }: {
  data: OverviewData; range: Range; hidden: string[]; setHidden: Dispatch<SetStateAction<string[]>>;
}) {
  const entering = useEntrance();
  const bars = data.timeline;
  const shown = SERIES.filter((s) => !hidden.includes(s.key));
  // A time of day names nothing once the chart covers more than a day, and
  // over a few days the date alone repeats.
  const days = (bars.length * data.bucket_seconds) / 86_400;
  const tick = (ms: number) => new Date(ms).toLocaleString([], {
    ...(days > 1.5 && { month: "short", day: "numeric" }),
    ...(days < 10 && { hour: "2-digit", minute: "2-digit", hour12: false }),
  });

  const { chart, frame, tip } = useBars(data, (bar) => shown.some((s) => bar[s.key] > 0) && {
    min_severity: "1", ...(hidden.length > 0 && { kinds: shown.map((s) => s.key).join(",") }) });

  return (
    <Card hero>
      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_230px] gap-x-8 gap-y-5">
        <div className="min-w-0 order-2 lg:order-1">
          <h2 className="sr-only lg:not-sr-only lg:mb-4 text-[18px] font-semibold">
            {range.window ? `Attacks ${range.phrase}` : "All attacks stored"}
          </h2>
          <div {...frame} className="h-56 md:h-72 lg:h-80"
               aria-label={`Alerts ${dateTimeOf(bars[0].bucket_ms)} to now: ${data.counts.high} high or critical, `
                 + `${data.counts.other} other, ${data.counts.scans} routine scans. `
                 + "Arrow keys choose a period, Enter opens it."}>
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={bars} margin={{ top: 4, right: 4, bottom: 0, left: -16 }}
                             {...chart}>
                <defs>
                  {SERIES.map((s) => (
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
                        dataKey={(bar: Bucket) => edge(bars, bars.indexOf(bar), shown.indexOf(s), shown)}
                        dot={bars.length < 3} activeDot={false} isAnimationActive={false} />
                ))}
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </div>
        <div className="order-1 lg:order-2 grid grid-cols-2 lg:grid-cols-1 gap-x-4 gap-y-4 lg:content-between">
          {SERIES.map((s, i) => {
            const off = hidden.includes(s.key);
            return (
              <button key={s.key} type="button" aria-pressed={!off} title={`Show or hide in the chart: ${s.label}`}
                      // The last one stays, or the chart would be empty.
                      onClick={() => setHidden((old) =>
                        off ? old.filter((k) => k !== s.key)
                          : old.length < SERIES.length - 1 ? [...old, s.key] : old)}
                      className={clsx("text-left rounded-xl min-w-0", i === 0 && "col-span-2 lg:col-span-1")}>
                <span className="flex items-center gap-2 text-[14px] text-muted">
                  <span className={clsx("w-2.5 h-2.5 rounded-[3px] shrink-0", off ? "bg-line" : s.swatch)} />
                  <span className={clsx(off && "line-through")}>{s.label}</span>
                </span>
                <span className={clsx("block font-bold tracking-tight leading-tight tabular-nums",
                                      i === 0 ? "text-[46px] lg:text-[52px]" : "text-[28px]")}>
                  <Count n={data.counts[s.key]} />
                </span>
                <span className="block text-xxs text-muted">{change(data.counts[s.key], data.previous?.[s.key], range)}</span>
              </button>
            );
          })}
          <p className="col-span-2 lg:col-span-1 text-xxs text-muted">
            {count(data.counts.events)} events in all, with and without an alert
          </p>
        </div>
      </div>
    </Card>
  );
}

/** Two rows with a scale each: one ban can answer a thousand detections, and
 * on one scale it would be invisible. */
function Ips({ data, phrase }: { data: OverviewData; phrase: string }) {
  const { detected, blocked, addresses_blocked: addresses, failed } = data.ips;
  return (
    <State empty={!detected && !blocked && !failed} emptyText={`The IPS detected and blocked nothing ${phrase}`}>
      <div className="flex flex-col gap-4">
        <IpsRow data={data} field="ips_detected" filters={{ source: "ips", min_severity: "1" }} label="detected" total={detected} color="rgb(var(--accent))" />
        <IpsRow data={data} field="ips_blocked" filters={{ tab: "all", source: "ips", blocks_only: "1" }} label="blocked" total={blocked} color="rgb(var(--ok))"
                note={blocked > 0 ? `${count(addresses)} ${addresses === 1 ? "address" : "addresses"}` : undefined} />
      </div>
      {failed > 0 && (
        <p className="mt-3 flex items-center gap-2 text-[13px]">
          <TriangleAlert size={16} aria-hidden className="text-danger shrink-0" />
          {count(failed)} {failed === 1 ? "block" : "blocks"} failed.
          <a href={linkTo("sensors")} className="text-link hover:underline">Sensor health</a>
        </p>
      )}
      <p className="text-xxs text-muted mt-3">Blocked counts only what the IPS log confirms.</p>
    </State>
  );
}

function IpsRow({ data, field, filters, label, total, note, color }: {
  data: OverviewData; filters: Record<string, string>; field: "ips_detected" | "ips_blocked"; label: string; total: number;
  note?: string; color: string;
}) {
  const { chart, frame, tip } = useBars(data, (bar) => bar[field] > 0 && filters);
  return (
    <div>
      <p className="flex items-baseline gap-2 mb-2">
        <span className="text-[26px] font-bold leading-none tabular-nums"><Count n={total} /></span>
        <span className="text-[14px] text-muted">{label}</span>
        {note && <span className="ml-auto text-xxs text-muted">{note}</span>}
      </p>
      <div {...frame} className="h-11 border-b border-line"
           aria-label={`${total} ${label}, over time. Arrow keys choose a period, Enter opens it.`}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data.timeline} margin={{ top: 0, right: 0, bottom: 0, left: 0 }}
                    {...chart}
                    barCategoryGap={data.timeline.length > 60 ? 0 : 1}>
            <Tooltip cursor={{ fill: "rgb(var(--raised))" }} {...tip} content={<BucketTip seconds={data.bucket_seconds} />}
                     wrapperStyle={{ zIndex: 5 }} />
            <Bar dataKey={field} name={label} fill={color} maxBarSize={24} minPointSize={0}
                 radius={data.timeline.length > 60 ? 0 : [3, 3, 0, 0]} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

function BucketTip({ active, payload, seconds }: {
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
          <span className="w-2 h-2 rounded-sm" style={{ background: SERIES.find((s) => s.label === p.name)?.color ?? p.color }} />
          {p.name}<span className="ml-auto pl-3 font-medium">{p.value.toLocaleString()}</span>
        </p>
      ))}
      {kinds.some((p) => p.value > 0) && <p className="text-muted mt-1">{window.matchMedia(NO_HOVER).matches ? "Tap again" : "Click"} to see them</p>}
    </div>
  );
}

/** That a ranked list is only its top. */
function OfAll({ shown, all, first = "most serious" }: { shown: number; all: number; first?: string }) {
  if (all <= shown) return null;
  return <p className="text-xxs text-muted mt-3">{shown} of {count(all)}, the {first} first.</p>;
}

/** Never seen before this time range, the most serious first. */
function NewSources({ rows }: { rows: SourceRow[] }) {
  const shown = rows.slice(0, RANKED);
  return (
    <>
      <ul className="-mt-2">
        {shown.map((s) => (
          <li key={s.src_ip} className="flex items-start justify-between gap-3 py-2.5 border-t border-line first:border-t-0">
            <div className="min-w-0">
              <Address ip={s.src_ip} className="text-[13px]" />
              <p className="text-xxs text-muted mt-0.5">
                {s.alerts === 0 ? "No alert" : `${count(s.alerts)} ${s.alerts === 1 ? "alert" : "alerts"}`}
                {s.high > 0 && `, ${count(s.high)} high`}
              </p>
            </div>
            <span className="text-xxs text-muted shrink-0 mt-0.5">{sinceOf((Date.now() - s.first_ms) / 1000)}</span>
          </li>
        ))}
      </ul>
      <OfAll shown={shown.length} all={rows[0]?.total ?? 0} />
    </>
  );
}
