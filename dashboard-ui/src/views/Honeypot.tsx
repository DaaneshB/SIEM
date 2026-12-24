import { api, EventRow, Stats } from "@/lib/api";
import { usePoll } from "@/lib/usePoll";
import { useState } from "react";
import { BarRow, Card, State, Stat, Table } from "@/components/ui";
import { EventDrawer } from "@/components/EventDrawer";
import { REQUEST_HEAD, RequestCells } from "@/components/RequestCells";
import { compact, dateTimeOf, titleOf } from "@/lib/format";
import {
  Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";

const PORT_NAMES: Record<number, string> = {
  22: "SSH", 23: "Telnet", 80: "HTTP", 443: "HTTPS", 445: "SMB", 3389: "RDP",
};

/**
 * Honeypot-only slice: everything here is unsolicited inbound traffic to a
 * box with no legitimate users, so there is no benign baseline to subtract
 * and every connection is worth counting.
 *
 * Credential attempts are shown as counts by username, never alongside the
 * passwords -- those are captured for analysis, not for display on a screen
 * someone might screenshot, and a reused password is still someone's.
 */
export function Honeypot() {
  const [selected, setSelected] = useState<string | null>(null);
  const stats = usePoll<Stats>(() => api.stats({ source: "honeypot" }), 15000);
  const events = usePoll<EventRow[]>(
    () => api.events({ source: "honeypot", limit: 200 }), 15000);

  const rows = events.data ?? [];
  const byPort = new Map<number, number>();
  for (const row of rows) {
    if (row.dst_port === null || row.dst_port === undefined) continue;
    byPort.set(row.dst_port, (byPort.get(row.dst_port) ?? 0) + 1);
  }
  const ports = [...byPort.entries()]
    .map(([port, n]) => ({ port, label: PORT_NAMES[port] ?? String(port), n }))
    .sort((a, b) => b.n - a.n);

  const classes = Object.entries(stats.data?.by_attack_class ?? {})
    .sort((a, b) => b[1] - a[1]);

  return (
    <div className="flex flex-col gap-4">
      <State loading={stats.loading && !stats.data} error={stats.error}>
        {!stats.data?.total_events ? (
          <Card title="Honeypot">
            <div className="flex flex-col items-center gap-2 py-10 text-center">
              <p className="text-[13px] text-muted">No honeypot observations ingested</p>
              <p className="text-xxs text-faint max-w-md">
                The listeners run on a disposable host, never on this machine.
                Observations reach the collector through <code>soc-ingest collect</code>,
                which reads the remote logs over SSH and resumes where it
                stopped. Until that has run, this view is empty by design.
              </p>
            </div>
          </Card>
        ) : (
          <>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Stat label="Connections" value={compact(stats.data.total_events)} />
              <Stat label="Findings" value={compact(stats.data.total_alerts)} tone="danger" />
              <Stat label="Unique sources" value={compact(stats.data.top_sources?.length ?? 0)} />
              <Stat label="Last seen"
                    value={<span className="text-[15px]">{dateTimeOf(stats.data.last_event_ms)}</span>} />
            </div>

            <div className="grid gap-4 lg:grid-cols-2">
              <Card title="Connections by port">
                <State empty={ports.length === 0}>
                  <div className="h-[260px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={ports} layout="vertical"
                                margin={{ left: 8, right: 16, top: 4, bottom: 4 }}>
                        <CartesianGrid horizontal={false} stroke="rgb(var(--line))" />
                        <XAxis type="number" tick={{ fontSize: 11, fill: "rgb(var(--faint))" }}
                               stroke="rgb(var(--line))" />
                        <YAxis type="category" dataKey="label" width={70}
                               tick={{ fontSize: 11, fill: "rgb(var(--muted))" }}
                               stroke="rgb(var(--line))" />
                        <Tooltip
                          contentStyle={{
                            background: "rgb(var(--surface))",
                            border: "1px solid rgb(var(--line))",
                            borderRadius: 10, fontSize: 12,
                          }}
                        />
                        <Bar dataKey="n" radius={[0, 4, 4, 0]}>
                          {ports.map((p) => (
                            <Cell key={p.port} fill="rgb(var(--accent))" />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </State>
              </Card>

              <Card title="What they tried">
                <State empty={classes.length === 0}>
                  <div className="flex flex-col gap-3.5">
                    {classes.map(([name, n]) => (
                      <BarRow key={name} label={titleOf(name)} value={n}
                              max={Math.max(1, ...classes.map(([, v]) => v))}
                              suffix={compact(n)} tone="danger" />
                    ))}
                  </div>
                </State>
              </Card>
            </div>

            <Card title="Recent observations">
              {/* Every row here is one event, so every row opens its record.
                  Top sources below is an aggregate and deliberately does
                  not -- it drills into the explorer instead. */}
              <State empty={rows.length === 0}>
                <Table head={["Time", "Source IP", "Port", "Attack class", ...REQUEST_HEAD]}>
                  {rows.slice(0, 25).map((row) => (
                    <tr key={row.uid} onClick={() => setSelected(row.uid)}
                        className="hover:bg-raised/60 cursor-pointer">
                      <td className="td font-mono text-xxs whitespace-nowrap">
                        {dateTimeOf(row.time_ms)}
                      </td>
                      <td className="td font-mono text-xxs">{row.src_ip ?? "--"}</td>
                      <td className="td tabular-nums">
                        {row.dst_port != null
                          ? `${row.dst_port}${PORT_NAMES[row.dst_port] ? ` (${PORT_NAMES[row.dst_port]})` : ""}`
                          : "--"}
                      </td>
                      <td className="td">{titleOf(row.attack_class)}</td>
                      <RequestCells row={row} />
                    </tr>
                  ))}
                </Table>
              </State>
            </Card>

            <Card title="Top sources">
              <State empty={(stats.data.top_sources ?? []).length === 0}>
                <Table head={["Source IP", "Connections", "Findings"]}>
                  {(stats.data.top_sources ?? []).slice(0, 20).map((s) => (
                    <tr key={s.src_ip}
                        onClick={() => { window.location.hash = `/explorer?src_ip=${s.src_ip}`; }}
                        className="hover:bg-raised/60 cursor-pointer">
                      <td className="td font-mono text-xxs">{s.src_ip}</td>
                      <td className="td tabular-nums">{compact(s.events)}</td>
                      <td className="td tabular-nums text-danger">{compact(s.alerts)}</td>
                    </tr>
                  ))}
                </Table>
              </State>
            </Card>
          </>
        )}
      </State>
      {selected && <EventDrawer uid={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}
