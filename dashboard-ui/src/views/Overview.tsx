import { Dispatch, ReactNode, SetStateAction, useState } from "react";
import { clsx } from "clsx";
import { TriangleAlert } from "lucide-react";
import { Bar, BarChart, ResponsiveContainer, Tooltip } from "recharts";
import { api, EventRow, GeoTotals, OverviewData, SourceRow } from "@/lib/api";
import { compact, count, dateTimeOf, sinceOf } from "@/lib/format";
import { linkTo, Range, useRoute } from "@/lib/route";
import { isMild, problemOf, sensorLabel } from "@/lib/sensors";
import { useRangePoll } from "@/lib/usePoll";
import { Address } from "@/components/Address";
import { AlertTable } from "@/components/AlertTable";
import { AttackChart, BucketTip, ChartWithNumbers, KINDS, SeriesNumber, useBars } from "@/components/AttackChart";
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
  const attacking = (geo.data?.countries ?? []).filter((c) => c.alerts > 0);
  const countries = attacking.slice(0, RANKED);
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
                <BarRow key={s.src_ip} label={<span className="font-mono">{s.src_ip}</span>}
                        href={linkTo("attacker", { src_ip: s.src_ip })} value={s[by]}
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
                <BarRow key={c.code} label={c.name} href={linkTo("attackers", { country: c.code })}
                        value={c.alerts} high={c.high} max={countries[0].alerts} suffix={count(c.alerts)}
                        tone="bg-accent" />
              ))}
            </div>
            <OfAll shown={countries.length} all={attacking.length} first="most alerts" />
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

/** Only there when something is wrong, or when the answer is not known. */
function SensorProblems() {
  const { data, error } = useRangePoll((window) => api.health(window), 10000);
  const ill = (data?.sensors ?? []).flatMap((s) => {
    const problem = problemOf(s);
    return problem ? [{ ...s, problem }] : [];
  });
  const none = data?.sensors.length === 0;
  const mild = !error && !none && ill.every(isMild);
  if (!error && !none && ill.length === 0) return null;
  return (
    <section aria-label="Sensor problems" className={clsx("rounded-2xl px-5 py-3.5 flex flex-col gap-2", mild ? "bg-warn/15" : "bg-danger/15")}>
      {error && <p className="text-[14px]">Could not check the sensors: {error}</p>}
      {none && <p className="text-[14px]">No sensor has reported yet.</p>}
      {ill.map((s) => (
        <p key={s.sensor} className="flex items-start gap-3 text-[14px] min-w-0">
          <TriangleAlert size={18} aria-hidden
                         className={clsx("mt-0.5 shrink-0", isMild(s) ? "text-warn" : "text-danger")} />
          <span className="min-w-0 break-words">
            <a href={linkTo("sensors")} className="font-semibold underline underline-offset-2 max-md:py-2">{sensorLabel(s.sensor)}</a>
            {" "}{s.problem}
          </span>
        </p>
      ))}
    </section>
  );
}

/** The chart, and beside it the numbers, which are its legend too. */
function Attacks({ data, range, hidden, setHidden }: {
  data: OverviewData; range: Range; hidden: string[]; setHidden: Dispatch<SetStateAction<string[]>>;
}) {
  const shown = KINDS.filter((s) => !hidden.includes(s.key));
  return (
    <Card hero>
      <ChartWithNumbers title={range.window ? `Attacks ${range.phrase}` : "All attacks stored"} chart={
        <AttackChart data={data} shown={shown}
                     filtersFor={(bar) => shown.some((s) => bar[s.key] > 0) && {
                       min_severity: "1", ...(hidden.length > 0 && { kinds: shown.map((s) => s.key).join(",") }) }}
                     label={`Alerts ${dateTimeOf(data.timeline[0].bucket_ms)} to now: ${data.counts.high} high or critical, `
                       + `${data.counts.other} other, ${data.counts.scans} routine scans.`} />
      }>
        {KINDS.map((s, i) => {
          const off = hidden.includes(s.key);
          return (
            <button key={s.key} type="button" aria-pressed={!off} title={`Show or hide in the chart: ${s.label}`}
                    // The last one stays, or the chart would be empty.
                    onClick={() => setHidden((old) =>
                      off ? old.filter((k) => k !== s.key)
                        : old.length < KINDS.length - 1 ? [...old, s.key] : old)}
                    className={clsx("text-left rounded-xl min-w-0", i === 0 && "col-span-2 lg:col-span-1")}>
              <SeriesNumber series={s} off={off} big={i === 0} n={data.counts[s.key]}
                            note={change(data.counts[s.key], data.previous?.[s.key], range)} />
            </button>
          );
        })}
        <p className="col-span-2 lg:col-span-1 text-xxs text-muted">
          {count(data.counts.events)} events in all, with and without an alert
        </p>
      </ChartWithNumbers>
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
          <a href={linkTo("sensors")} className="text-link hover:underline">Sensors</a>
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
