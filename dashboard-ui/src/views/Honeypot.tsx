import { ActivityData, api, EventRow, Stats } from "@/lib/api";
import { linkTo, useRoute } from "@/lib/route";
import { useRangePoll } from "@/lib/usePoll";
import { BarRow, Card, Outdated, State, Table } from "@/components/ui";
import { Address } from "@/components/Address";
import { AlertTable } from "@/components/AlertTable";
import { AttackChart, ChartWithNumbers, KINDS, NO_ALERT, SeriesNumber } from "@/components/AttackChart";
import { PORT_NAMES, compact, count, sinceOf, titleOf } from "@/lib/format";

/** On the Events page: whatever the honeypot saw. */
const HERE = { tab: "all", source: "honeypot" };
const SHOWN = [...KINDS, NO_ALERT];
const NEWEST = 25;

/**
 * What reached the honeypot. Nobody has a reason to connect to it, so every
 * connection counts, also one that caused no alert.
 */
export function Honeypot() {
  const { range } = useRoute();
  const { data, error, loading } = useRangePoll<Stats>(
    (window) => api.stats({ source: "honeypot", window }), 15000);
  const activity = useRangePoll<ActivityData>((window) => api.activity("honeypot", window), 15000);
  const events = useRangePoll<EventRow[]>(
    (window) => api.events({ source: "honeypot", limit: NEWEST, window }), 15000);

  if (!data || (error && !data.total_events)) return <State loading={loading} error={error}>{null}</State>;
  if (!data.total_events) {
    return (
      <Card>
        <div className="flex flex-col items-center gap-2 py-10 text-center">
          <p className="text-[14px]">The honeypot saw nothing {range.phrase}</p>
          <p className="text-[13px] text-muted max-w-md">
            If a longer time range is empty too, nothing has been collected yet. The honeypot runs on a
            server of its own, and <code>soc-ingest collect</code> reads its logs over SSH.
          </p>
        </div>
      </Card>
    );
  }

  const { top_ports: ports, top_paths: paths = [], alert_counts: counts } = data;
  const classes = Object.entries(data.by_attack_class).sort((a, b) => b[1] - a[1]);
  const numbers = { ...counts, none: data.total_events - data.total_alerts };

  return (
    <div className="flex flex-col gap-5">
      {/* One that never loaded says so in its own place. */}
      <Outdated error={error ?? (activity.data && activity.error) ?? (events.data && events.error)} />
      <Card hero>
        <ChartWithNumbers title={range.window ? `Connections ${range.phrase}` : "All connections stored"} chart={
          <State loading={activity.loading && !activity.data} error={activity.data ? null : activity.error}>
            {activity.data && <Connections key={range.id} data={activity.data} total={data.total_events} />}
          </State>
        }>
          <div className="col-span-2 lg:col-span-1">
            <SeriesNumber series={{ label: "Connections" }} n={data.total_events} big
                          note={`From ${count(data.unique_sources)} ${data.unique_sources === 1 ? "address" : "addresses"}, the newest ${sinceOf((Date.now() - (data.last_event_ms ?? 0)) / 1000)}`} />
          </div>
          {SHOWN.map((s) => <div key={s.key}><SeriesNumber series={s} n={numbers[s.key]} /></div>)}
        </ChartWithNumbers>
      </Card>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card title="Connections by port">
          <State empty={ports.length === 0} emptyText={`No port recorded ${range.phrase}`}>
            <div className="flex flex-col gap-3.5">
              {ports.map(({ port, events: n }) => (
                <BarRow key={port} value={n} max={ports[0].events} suffix={count(n)} tone="bg-accent"
                        href={linkTo("events", { ...HERE, dst_port: String(port) })}
                        label={PORT_NAMES[port] ? `${PORT_NAMES[port]}, port ${port}` : `Port ${port}`} />
              ))}
            </div>
          </State>
        </Card>
        <Card title="What they tried">
          <div className="flex flex-col gap-3.5">
            {classes.map(([name, n]) => (
              <BarRow key={name} value={n} max={classes[0][1]} suffix={count(n)}
                      tone={name === "(benign)" ? "bg-faint" : "bg-accent"}
                      href={name === "(benign)" ? undefined : linkTo("events", { ...HERE, attack_class: name })}
                      label={name === "(benign)" ? "No attack recognised" : titleOf(name)} />
            ))}
          </div>
        </Card>
        <Card title="Busiest addresses">
          <Table head={["Address", "Connections", "Alerts"]}>
            {data.top_sources.map((s) => (
              <tr key={s.src_ip}>
                <td className="td"><Address ip={s.src_ip} className="inline-block max-lg:py-1.5" /></td>
                <td className="td tabular-nums">{compact(s.events)}</td>
                <td className="td tabular-nums">{compact(s.alerts)}</td>
              </tr>
            ))}
          </Table>
        </Card>
        <Card title="Paths requested">
          <State empty={paths.length === 0} emptyText={`No web request ${range.phrase}`}>
            <Table head={["Path", "Requests", "Alerts"]}>
              {paths.map((p) => (
                <tr key={p.path}>
                  <td className="td font-mono w-full max-w-0 truncate" title={p.path}>{p.path}</td>
                  <td className="td tabular-nums">{compact(p.requests)}</td>
                  <td className="td tabular-nums">{compact(p.alerts)}</td>
                </tr>
              ))}
            </Table>
          </State>
        </Card>
      </div>

      <Card title="Newest connections" action={
        <a href={linkTo("events", HERE)} className="text-[13px] text-link hover:underline max-md:py-3 max-md:-my-3">All connections</a>
      }>
        <AlertTable rows={events.data ?? []} error={events.data ? null : events.error}
                    loading={events.loading && !events.data} />
      </Card>
    </div>
  );
}

function Connections({ data, total }: { data: ActivityData; total: number }) {
  const timeline = data.timeline.map((bar) => ({ ...bar, none: bar.events - bar.high - bar.other - bar.scans }));
  return <AttackChart data={{ ...data, timeline }} shown={SHOWN} filtersFor={(bar) => bar.events > 0 && HERE}
                      label={`${total} connections over time.`} />;
}
