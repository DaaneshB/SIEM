import { Dispatch, ReactNode, SetStateAction, useState } from "react";
import { clsx } from "clsx";
import { TriangleAlert } from "lucide-react";
import {
  Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { api, EventRow, GeoTotals, OverviewData, SensorHealth, SourceRow } from "@/lib/api";
import { compact, dateTimeOf, sinceOf } from "@/lib/format";
import { linkTo, Range, useRoute } from "@/lib/route";
import { sensorLabel } from "@/lib/sensors";
import { useRangePoll } from "@/lib/usePoll";
import { Address } from "@/components/Address";
import { EventTable } from "@/components/EventTable";
import { Card, Stat, State, Table } from "@/components/ui";

const NEWEST = 10;
const COUNTRIES = 10;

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
    .sort((a, b) => b.alerts - a.alerts || b.events - a.events).slice(0, COUNTRIES);

  return (
    <div className="flex flex-col gap-4">
      <SensorProblems />

      {data && error && (
        <p className="text-[13px] text-danger">Could not refresh, so these numbers are old: {error}</p>
      )}
      <State loading={loading && !data} error={data ? null : error}>
        {data && (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <Stat label="High and critical" value={compact(data.counts.high)} tone="danger"
                    note={change(data.counts.high, data.previous?.high, range)} />
              <Stat label="Other alerts" value={compact(data.counts.other)}
                    note={change(data.counts.other, data.previous?.other, range)} />
              <Stat label="Routine scans" value={compact(data.counts.scans)} tone="ink"
                    note={change(data.counts.scans, data.previous?.scans, range)} />
              <Stat label="All events" value={compact(data.counts.events)} tone="ink"
                    note="With and without an alert" />
            </div>
            <AttackChart data={data} hidden={hidden} setHidden={setHidden} />
            <IpsStrip data={data} phrase={range.phrase} />
          </>
        )}
      </State>

      <Card title="Newest high and critical alerts" action={
        <More href={linkTo("detections", { min_severity: "4" })}>All in Detections</More>
      }>
        <EventTable rows={newest.data ?? []} error={newest.error}
                    loading={newest.loading && !newest.data}
                    emptyText={`No high or critical alert ${range.phrase}`} />
      </Card>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card title="New addresses">
          <State loading={loading && !data} error={data ? null : error} empty={!data?.new_sources?.length}
                 emptyText={data?.new_sources
                   ? `No new address ${range.phrase}`
                   : "Nothing older is stored, so there is no telling which are new"}>
            <Sources rows={data?.new_sources ?? []} />
          </State>
        </Card>
        <Card title="Top attackers">
          <State loading={loading && !data} error={data ? null : error} empty={!data?.top_sources.length}
                 emptyText={`No address caused an alert ${range.phrase}`}>
            <Sources rows={data?.top_sources ?? []} />
          </State>
        </Card>
        <Card title="Top countries" action={<More href={linkTo("map")}>Threat map</More>}>
          <State loading={geo.loading && !geo.data} error={geo.error} empty={countries.length === 0}
                 emptyText={geo.data?.available === false ? "No geolocation database loaded"
                   : geo.data?.scopes.length ? `No address could be placed in a country ${range.phrase}`
                   : undefined}>
            <Table head={["Country", "Events", "Alerts"]}>
              {countries.map((c) => (
                <tr key={c.code} className="hover:bg-raised/60">
                  <td className="td">
                    <a href={linkTo("map", { country: c.code })}
                       className="hover:text-accent hover:underline">{c.name}</a>
                  </td>
                  <td className="td tabular-nums">{compact(c.events)}</td>
                  <td className="td tabular-nums text-danger">{compact(c.alerts)}</td>
                </tr>
              ))}
            </Table>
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
  return <a href={href} className="text-xxs text-accent hover:underline">{children}</a>;
}

/** What is wrong with a sensor, or null. */
function problemOf(s: SensorHealth): string | null {
  const heard = `Last heard from ${sinceOf(s.silent_seconds)}.`;
  switch (s.status) {
    case "healthy": return null;
    case "down": return `is down. ${s.detail ?? heard}`;
    case "degraded": return `has a problem. ${s.detail ?? heard}`;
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

/** Only there when something is wrong, or when the answer is not known. */
function SensorProblems() {
  const { data, error } = useRangePoll((window) => api.health(window), 10000);
  const ill = (data?.sensors ?? []).flatMap((s) => {
    const problem = problemOf(s);
    return problem ? [{ ...s, problem }] : [];
  });
  const none = data?.sensors.length === 0;
  if (!error && !none && ill.length === 0) return null;
  return (
    <section aria-label="Sensor problems" className="card border-l-4 border-l-danger p-4 flex flex-col gap-2">
      {error && <p className="text-[13px]">Could not check the sensors: {error}</p>}
      {none && <p className="text-[13px]">No sensor has reported yet.</p>}
      {ill.map((s) => (
        <p key={s.sensor} className="flex items-start gap-2 text-[13px] min-w-0">
          <TriangleAlert size={15} aria-hidden
                         className={clsx("mt-0.5 shrink-0", ["degraded", "quiet"].includes(s.status) ? "text-warn" : "text-danger")} />
          <span className="min-w-0 break-words">
            <a href={linkTo("sensors")} className="font-medium hover:underline">{sensorLabel(s.sensor)}</a>
            {" "}{s.problem}
          </span>
        </p>
      ))}
    </section>
  );
}

/** From the axis up: what matters most has the flat baseline. */
const SERIES = [
  { key: "high", label: "High and critical", color: "rgb(var(--danger))", swatch: "bg-danger" },
  { key: "other", label: "Other alerts", color: "rgb(var(--accent))", swatch: "bg-accent" },
  { key: "scans", label: "Routine scans", color: "rgb(var(--faint))", swatch: "bg-faint" },
] as const;

function AttackChart({ data, hidden, setHidden }: {
  data: OverviewData; hidden: string[]; setHidden: Dispatch<SetStateAction<string[]>>;
}) {
  const shown = SERIES.filter((s) => !hidden.includes(s.key));
  const bars = data.timeline;
  // A time of day names nothing once the chart covers more than a day, and
  // over a few days the date alone repeats.
  const days = (bars.length * data.bucket_seconds) / 86_400;
  const tick = (ms: number) => new Date(ms).toLocaleString([], {
    ...(days > 1.5 && { month: "short", day: "numeric" }),
    ...(days < 10 && { hour: "2-digit", minute: "2-digit", hour12: false }),
  });

  return (
    <Card title="Attacks over time" action={
      // The legend, and a way to look past the scans.
      <div className="flex flex-wrap justify-end gap-x-3 gap-y-1">
        {SERIES.map((s) => (
          <button key={s.key} type="button" aria-pressed={!hidden.includes(s.key)}
                  title={`Show or hide: ${s.label}`}
                  onClick={() => setHidden((old) =>
                    old.includes(s.key) ? old.filter((k) => k !== s.key) : [...old, s.key])}
                  className={clsx("inline-flex items-center gap-1.5 min-h-11 md:min-h-0 text-xxs text-muted hover:text-ink",
                                  hidden.includes(s.key) && "opacity-50 line-through")}>
            <span className={clsx("w-2 h-2 rounded-sm", s.swatch)} />{s.label}
          </button>
        ))}
      </div>
    }>
      <div className="h-72 lg:h-96" role="img"
           aria-label={`Alerts ${dateTimeOf(bars[0].bucket_ms)} to now: ${data.counts.high} high or critical, `
             + `${data.counts.other} other, ${data.counts.scans} routine scans`}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={bars} barCategoryGap={bars.length > 120 ? 0 : 1}
                    margin={{ top: 4, right: 0, bottom: 0, left: -16 }}>
            <CartesianGrid vertical={false} stroke="rgb(var(--line))" />
            <XAxis dataKey="bucket_ms" tickFormatter={tick} minTickGap={36} tickLine={false}
                   tick={{ fontSize: 11, fill: "rgb(var(--muted))" }} stroke="rgb(var(--line))" />
            <YAxis allowDecimals={false} tickFormatter={compact} tickLine={false} axisLine={false}
                   tick={{ fontSize: 11, fill: "rgb(var(--muted))" }} />
            <Tooltip cursor={{ fill: "rgb(var(--raised))" }} content={<BucketTip seconds={data.bucket_seconds} />} />
            {shown.map((s) => (
              <Bar key={s.key} dataKey={s.key} name={s.label} stackId="alerts" fill={s.color}
                   maxBarSize={24} isAnimationActive={false} />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </Card>
  );
}

/** Two rows with a scale each: one ban can answer a thousand detections, and
 * on one scale it would be invisible. */
function IpsStrip({ data, phrase }: { data: OverviewData; phrase: string }) {
  const { detected, blocked, addresses_blocked: addresses, failed } = data.ips;
  return (
    <Card title="Intrusion prevention">
      <State empty={!detected && !blocked && !failed} emptyText={`The IPS detected and blocked nothing ${phrase}`}>
        <div className="flex flex-col gap-3">
          <StripRow data={data} field="ips_detected" label="Detected" count={detected}
                    color="rgb(var(--muted))" />
          <StripRow data={data} field="ips_blocked" label="Blocked" count={blocked}
                    note={blocked > 0 ? `${compact(addresses)} ${addresses === 1 ? "address" : "addresses"}` : undefined}
                    color="rgb(var(--ok))" />
          <div className="flex justify-between text-xxs text-muted tabular-nums md:pl-40">
            <span>{dateTimeOf(data.timeline[0].bucket_ms)}</span>
            <span>Now</span>
          </div>
        </div>
        {failed > 0 && (
          <p className="mt-3 flex items-center gap-2 text-[13px]">
            <TriangleAlert size={15} aria-hidden className="text-danger shrink-0" />
            {compact(failed)} {failed === 1 ? "block" : "blocks"} failed.
            <a href={linkTo("sensors")} className="text-accent hover:underline">Sensor health</a>
          </p>
        )}
        <p className="text-xxs text-muted mt-3">Blocked counts only what the IPS log confirms.</p>
      </State>
    </Card>
  );
}

function StripRow({ data, field, label, count, note, color }: {
  data: OverviewData; field: "ips_detected" | "ips_blocked"; label: string; count: number;
  note?: string; color: string;
}) {
  return (
    <div className="flex flex-col gap-1 md:flex-row md:items-end md:gap-4">
      <div className="flex flex-wrap items-baseline gap-x-2 md:w-36 shrink-0">
        <span className="text-[17px] font-semibold tabular-nums">{compact(count)}</span>
        <span className="text-[13px] text-muted">{label}</span>
        {note && <span className="text-xxs text-muted md:w-full">{note}</span>}
      </div>
      <div className="h-10 min-w-0 md:flex-1 border-b border-line" role="img"
           aria-label={`${label} over time: ${count} in all`}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data.timeline} margin={{ top: 0, right: 0, bottom: 0, left: 0 }}
                    barCategoryGap={data.timeline.length > 120 ? 0 : 1}>
            <Tooltip cursor={{ fill: "rgb(var(--raised))" }} content={<BucketTip seconds={data.bucket_seconds} />} />
            <Bar dataKey={field} name={label} fill={color} maxBarSize={24}
                 isAnimationActive={false} />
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
  const short = (ms: number) => new Date(ms).toLocaleString([], {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
  return (
    <div className="rounded-lg border border-line bg-surface px-3 py-2 text-xxs shadow-lg">
      <p className="text-muted mb-1">{short(from)} to {short(from + seconds * 1000)}</p>
      {payload.map((p) => (
        <p key={p.name} className="flex items-center gap-1.5 tabular-nums">
          <span className="w-2 h-2 rounded-sm" style={{ background: p.color }} />
          {p.name}<span className="ml-auto pl-3 font-medium">{p.value.toLocaleString()}</span>
        </p>
      ))}
    </div>
  );
}

function Sources({ rows }: { rows: SourceRow[] }) {
  return (
    <>
      <Table head={["Address", "Events", "Alerts", "High"]}>
        {rows.map((s) => (
          <tr key={s.src_ip} className="hover:bg-raised/60">
            <td className="td text-xxs"><Address ip={s.src_ip} /></td>
            <td className="td tabular-nums">{compact(s.events)}</td>
            <td className="td tabular-nums">{compact(s.alerts)}</td>
            <td className="td tabular-nums text-danger">{compact(s.high)}</td>
          </tr>
        ))}
      </Table>
      {rows.length > 0 && rows[0].total > rows.length && (
        <p className="text-xxs text-muted mt-6">{rows.length} of {compact(rows[0].total)}, the most serious first.</p>
      )}
    </>
  );
}
