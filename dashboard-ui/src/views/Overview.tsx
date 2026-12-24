import { api, Stats } from "@/lib/api";
import { useRangePoll } from "@/lib/usePoll";
import { BarRow, Card, Stat, State, Table } from "@/components/ui";
import { Address } from "@/components/Address";
import { sensorStyle } from "@/lib/sensors";
import { SEVERITY, compact, dateTimeOf, titleOf } from "@/lib/format";
import {
  Area, AreaChart, Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";

/** Maps a sensor to the tone name BarRow understands. */
function toneOfSensor(name: string): string {
  const fill = sensorStyle(name).fill;
  if (fill.includes("danger")) return "danger";
  if (fill.includes("warn")) return "warn";
  if (fill.includes("ok")) return "ok";
  if (fill.includes("accent")) return "accent";
  return "faint";
}

export function Overview() {
  const { data, error, loading } = useRangePoll<Stats>((window) => api.stats({ window }), 5000);

  const classes = Object.entries(data?.by_attack_class ?? {})
    .filter(([name]) => name !== "(benign)")
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([name, n]) => ({ name: titleOf(name), n }));

  const timeline = (data?.timeline ?? []).map((b) => ({
    t: b.bucket_ms, events: b.total, alerts: b.alerts,
  }));
  // A time of day names nothing once the chart covers more than a day.
  const days = timeline.length > 0
    && timeline[timeline.length - 1].t - timeline[0].t > 36 * 3_600_000;
  const tick = (ms: number) => new Date(ms).toLocaleString([], days
    ? { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false }
    : { hour: "2-digit", minute: "2-digit", hour12: false });

  return (
    <State loading={loading && !data} error={error}>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-4">
        <Stat label="Events" value={compact(data?.total_events ?? 0)} />
        <Stat label="High and critical" value={compact(data?.alert_counts.high ?? 0)} tone="danger" />
        <Stat label="Other alerts" value={compact(data?.alert_counts.other ?? 0)} tone="warn" />
        <Stat label="Routine scans" value={compact(data?.alert_counts.scans ?? 0)} tone="ink" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card title="Events over time" className="lg:col-span-2">
          <State empty={timeline.length === 0}>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timeline} margin={{ top: 4, right: 8, bottom: 0, left: -18 }}>
                  <defs>
                    <linearGradient id="ev" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="rgb(var(--accent))" stopOpacity={0.35} />
                      <stop offset="100%" stopColor="rgb(var(--accent))" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <XAxis dataKey="t" tickFormatter={tick} tick={{ fontSize: 11 }} stroke="rgb(var(--faint))"
                         tickLine={false} minTickGap={28} />
                  <YAxis tick={{ fontSize: 11 }} stroke="rgb(var(--faint))" tickLine={false} axisLine={false} />
                  <Tooltip
                    labelFormatter={dateTimeOf}
                    contentStyle={{
                      background: "rgb(var(--surface))", border: "1px solid rgb(var(--line))",
                      borderRadius: 10, fontSize: 12, color: "rgb(var(--ink))",
                    }}
                  />
                  <Area type="monotone" dataKey="events" stroke="rgb(var(--accent))"
                        strokeWidth={1.5} fill="url(#ev)" />
                  <Area type="monotone" dataKey="alerts" stroke="rgb(var(--danger))"
                        strokeWidth={1.5} fill="none" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </State>
        </Card>

        <Card title="Attack classes">
          <State empty={classes.length === 0}>
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={classes} layout="vertical" margin={{ left: 44, right: 8 }}>
                  <XAxis type="number" hide />
                  <YAxis type="category" dataKey="name" width={128}
                         tick={{ fontSize: 11 }} stroke="rgb(var(--faint))"
                         tickLine={false} axisLine={false} />
                  <Tooltip
                    cursor={{ fill: "rgb(var(--raised))" }}
                    contentStyle={{
                      background: "rgb(var(--surface))", border: "1px solid rgb(var(--line))",
                      borderRadius: 10, fontSize: 12, color: "rgb(var(--ink))",
                    }}
                  />
                  <Bar dataKey="n" fill="rgb(var(--accent))" radius={[0, 4, 4, 0]} barSize={12} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </State>
        </Card>

        <Card title="Top sources" className="lg:col-span-2">
          <State empty={(data?.top_sources ?? []).length === 0}>
            <Table head={["Address", "Events", "Alerts"]}>
              {(data?.top_sources ?? []).map((s) => (
                <tr key={s.src_ip} className="hover:bg-raised/60">
                  <td className="td"><Address ip={s.src_ip} /></td>
                  <td className="td tabular-nums">{s.events}</td>
                  <td className="td tabular-nums text-danger">{s.alerts}</td>
                </tr>
              ))}
            </Table>
          </State>
        </Card>

        <Card title="Severity">
          {/* Bars, not pills. Five short pills in a card sized beside a
              chart left most of the box empty and made the proportions
              invisible -- the one thing a severity breakdown is for. */}
          <State empty={Object.keys(data?.by_severity ?? {}).length === 0}>
            <div className="flex flex-col gap-3.5">
              {(() => {
                const rows = Object.entries(data?.by_severity ?? {})
                  .sort((a, b) => Number(b[0]) - Number(a[0]));
                const max = Math.max(1, ...rows.map(([, n]) => n));
                return rows.map(([id, n]) => (
                  <BarRow
                    key={id}
                    label={SEVERITY[Number(id)]?.label ?? `Severity ${id}`}
                    value={n}
                    max={max}
                    suffix={compact(n)}
                    tone={SEVERITY[Number(id)]?.tone ?? "faint"}
                  />
                ));
              })()}
            </div>
          </State>
        </Card>

        <Card title="Top paths" className="lg:col-span-2">
          <State empty={(data?.top_paths ?? []).length === 0}>
            <Table head={["Path", "Requests", "Alerts"]}>
              {(data?.top_paths ?? []).map((p) => (
                <tr key={p.path} className="hover:bg-raised/60">
                  <td className="td font-mono w-full max-w-0 truncate" title={p.path}>{p.path}</td>
                  <td className="td tabular-nums">{p.requests}</td>
                  <td className="td tabular-nums text-danger">{p.alerts}</td>
                </tr>
              ))}
            </Table>
          </State>
        </Card>

        <Card title="By sensor">
          {/* Each sensor keeps the same colour it has in every other view. */}
          <State empty={Object.keys(data?.by_source ?? {}).length === 0}>
            <div className="flex flex-col gap-3.5">
              {(() => {
                const rows = Object.entries(data?.by_source ?? {})
                  .sort((a, b) => b[1] - a[1]);
                const max = Math.max(1, ...rows.map(([, n]) => n));
                return rows.map(([name, n]) => (
                  <BarRow key={name} label={name} value={n} max={max}
                          suffix={compact(n)} tone={toneOfSensor(name)} />
                ));
              })()}
            </div>
          </State>
        </Card>
      </div>
    </State>
  );
}
