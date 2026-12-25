import { api, EventRow, Stats } from "@/lib/api";
import { useRoute } from "@/lib/route";
import { useRangePoll } from "@/lib/usePoll";
import { useState } from "react";
import { BarRow, Card, State, Stat, Table } from "@/components/ui";
import { Address } from "@/components/Address";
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
  const { range } = useRoute();
  const [selected, setSelected] = useState<string | null>(null);
  const stats = useRangePoll<Stats>(
    (window) => api.stats({ source: "honeypot", window }), 15000);
  const events = useRangePoll<EventRow[]>(
    (window) => api.events({ source: "honeypot", limit: 25, window }), 15000);

  const rows = events.data ?? [];
  // Counted by the server over every event, not over the page of rows above.
  const ports = (stats.data?.top_ports ?? []).map(({ port, events: n }) => ({
    port, n, label: PORT_NAMES[port] ?? String(port),
  }));

  const classes = Object.entries(stats.data?.by_attack_class ?? {})
    .sort((a, b) => b[1] - a[1]);

  return (
    <div className="flex flex-col gap-4">
      <State loading={stats.loading && !stats.data} error={stats.error}>
        {!stats.data?.total_events ? (
          <Card title="Honeypot">
            <div className="flex flex-col items-center gap-2 py-10 text-center">
              <p className="text-[13px] text-muted">No honeypot observations {range.phrase}</p>
              <p className="text-xxs text-faint max-w-md">
                If a longer time range is empty too, nothing has been collected
                yet. The listeners run on a disposable host, never on this
                machine; <code>soc-ingest collect</code> reads their logs over
                SSH and resumes where it stopped.
              </p>
            </div>
          </Card>
        ) : (
          <>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <Stat label="Connections" value={compact(stats.data.total_events)} tone="ink" />
              <Stat label="High and critical" value={compact(stats.data.alert_counts.high)} tone="danger" />
              <Stat label="Other alerts" value={compact(stats.data.alert_counts.other)} />
              <Stat label="Routine scans" value={compact(stats.data.alert_counts.scans)} tone="ink" />
              <Stat label="Unique sources" value={compact(stats.data.unique_sources)} tone="ink" />
              <Stat label="Last seen"
                    value={<span className="text-[15px]">{dateTimeOf(stats.data.last_event_ms)}</span>} />
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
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
                              suffix={compact(n)} />
                    ))}
                  </div>
                </State>
              </Card>
            </div>

            <Card title="Paths requested">
              <State empty={!stats.data.top_paths?.length} emptyText={`No web request ${range.phrase}`}>
                <Table head={["Path", "Requests", "Findings"]}>
                  {(stats.data.top_paths ?? []).map((p) => (
                    <tr key={p.path}>
                      <td className="td font-mono w-full max-w-0 truncate" title={p.path}>{p.path}</td>
                      <td className="td tabular-nums">{compact(p.requests)}</td>
                      <td className="td tabular-nums text-danger">{compact(p.alerts)}</td>
                    </tr>
                  ))}
                </Table>
              </State>
            </Card>

            <Card title="Recent observations">
              {/* Every row here is one event, so every row opens its record.
                  Top sources below is an aggregate and does not. */}
              <State loading={events.loading && !events.data} error={events.error}
                     empty={rows.length === 0}>
                <Table head={["Time", "Source IP", "Port", "Attack class", ...REQUEST_HEAD]}>
                  {rows.map((row) => (
                    <tr key={row.uid} onClick={() => setSelected(row.uid)}
                        className="hover:bg-raised/60 cursor-pointer">
                      <td className="td font-mono text-xxs whitespace-nowrap">
                        {dateTimeOf(row.time_ms)}
                      </td>
                      <td className="td text-xxs"><Address ip={row.src_ip} /></td>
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
                    <tr key={s.src_ip} className="hover:bg-raised/60">
                      <td className="td text-xxs"><Address ip={s.src_ip} /></td>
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
