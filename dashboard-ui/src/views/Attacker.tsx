import { ReactNode } from "react";
import { clsx } from "clsx";
import { api, EventRow, SensorActivity, SourceProfile } from "@/lib/api";
import { compact, dateTimeOf, titleOf } from "@/lib/format";
import { linkTo, useRoute } from "@/lib/route";
import { sensorLabel, sensorStyle } from "@/lib/sensors";
import { useRangePoll } from "@/lib/usePoll";
import { EventTable } from "@/components/EventTable";
import { BarRow, Card, Stat, State, Table } from "@/components/ui";

const NEWEST = 50;

/** Everything the sensors know about one address. */
export function Attacker() {
  const { params, range } = useRoute();
  const ip = params.get("src_ip") ?? "";
  if (!ip) {
    return (
      <Card title="Attacker">
        <State empty emptyText="Click any address in the dashboard to see its page">{null}</State>
      </Card>
    );
  }
  // Keyed, so going from one address to another cannot mix the two.
  return <Profile key={ip} ip={ip} phrase={range.phrase} />;
}

function Profile({ ip, phrase }: { ip: string; phrase: string }) {
  const source = useRangePoll<SourceProfile>((window) => api.source(ip, window), 15000);
  const events = useRangePoll<EventRow[]>(
    (window) => api.events({ src_ip: ip, limit: NEWEST, window }), 15000);
  const { data } = source;
  // The timeline has a row for the threshold rules, but they saw nothing
  // themselves.
  const sensors = (data?.sensors ?? []).filter((s) => s.sensor !== "correlation");
  const classes = Object.entries(data?.stats.by_attack_class ?? {})
    .filter(([name]) => name !== "(benign)")
    .sort((a, b) => b[1] - a[1]);

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <h2 className="font-mono text-[20px] font-medium break-all">{ip}</h2>
        <State loading={source.loading && !data} error={source.error}>
          {data && (
            <dl className="grid grid-cols-2 lg:grid-cols-5 gap-x-6 gap-y-4 mt-4">
              <Fact label="Country">{data.place}</Fact>
              <Fact label="First seen">{dateTimeOf(data.first_ms)}</Fact>
              <Fact label="Last seen">{dateTimeOf(data.last_ms)}</Fact>
              <Fact label="Seen by">
                <span className="flex flex-wrap gap-1">
                  {sensors.length === 0 && `No sensor ${phrase}`}
                  {sensors.map(({ sensor }) => (
                    <span key={sensor} className={`pill ${sensorStyle(sensor).pill}`}>
                      {sensorLabel(sensor)}
                    </span>
                  ))}
                </span>
              </Fact>
              <Fact label="IPS">
                {data.ips.last_block_ms != null
                  ? `Last blocked ${dateTimeOf(data.ips.last_block_ms)}`
                  : data.ips.last_decision_ms != null
                    ? `Last decided to block ${dateTimeOf(data.ips.last_decision_ms)}`
                    : data.ips.events > 0 ? "Reported, no block recorded" : "Never reported"}
              </Fact>
            </dl>
          )}
        </State>
      </Card>

      {data && data.last_ms === null && (
        <Card><State empty emptyText="No sensor has ever seen this address">{null}</State></Card>
      )}

      {data && data.last_ms !== null && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <Stat label="Events" value={compact(data.stats.total_events)} />
            <Stat label="High and critical" value={compact(data.stats.alert_counts.high)} tone="danger" />
            <Stat label="Other alerts" value={compact(data.stats.alert_counts.other)} tone="warn" />
            <Stat label="Routine scans" value={compact(data.stats.alert_counts.scans)} tone="ink" />
          </div>

          <Card title="Timeline">
            <State empty={data.sensors.length === 0}>
              <Timeline sensors={data.sensors} bucketMs={data.bucket_seconds * 1000} />
            </State>
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Card title="Attack types">
              <State empty={classes.length === 0} emptyText={`No attack recognised ${phrase}`}>
                <div className="flex flex-col gap-3.5">
                  {classes.map(([name, n]) => (
                    <BarRow key={name} label={titleOf(name)} value={n} max={classes[0][1]}
                            suffix={compact(n)} tone="danger" />
                  ))}
                </div>
              </State>
            </Card>
            <Card title="Ports">
              <State empty={data.stats.top_ports.length === 0} emptyText={`No port recorded ${phrase}`}>
                <Table head={["Port", "Events", "Alerts"]}>
                  {data.stats.top_ports.map((p) => (
                    <tr key={p.port}>
                      <td className="td tabular-nums">{p.port}</td>
                      <td className="td tabular-nums">{compact(p.events)}</td>
                      <td className="td tabular-nums text-danger">{compact(p.alerts)}</td>
                    </tr>
                  ))}
                </Table>
              </State>
            </Card>
            <Card title="Paths requested">
              <State empty={!data.stats.top_paths?.length} emptyText={`No web request ${phrase}`}>
                <Table head={["Path", "Requests"]}>
                  {(data.stats.top_paths ?? []).map((p) => (
                    <tr key={p.path}>
                      <td className="td font-mono w-full max-w-0 truncate" title={p.path}>{p.path}</td>
                      <td className="td tabular-nums">{compact(p.requests)}</td>
                    </tr>
                  ))}
                </Table>
              </State>
            </Card>
          </div>

          <Card title="Events" action={
            <a href={linkTo("explorer", { src_ip: ip })} className="text-xxs text-accent hover:underline">
              Open in the event explorer
            </a>
          }>
            <EventTable rows={events.data ?? []} error={events.error}
                        loading={events.loading && !events.data} />
            {events.data?.length === NEWEST && (
              <p className="text-xxs text-faint mt-6">The newest {NEWEST}.</p>
            )}
          </Card>
        </>
      )}
    </div>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="label mb-1">{label}</dt>
      <dd className="text-[13px] break-words">{children}</dd>
    </div>
  );
}

/**
 * One row for each sensor on one time axis, from the first event to the last.
 *
 * Not from the start of the time range: an attack is often over in a minute,
 * and on a 30-day axis that is one line. Height is the square root of the
 * count, on one scale for all rows, or one loud sensor would flatten the rest.
 */
function Timeline({ sensors, bucketMs }: { sensors: SensorActivity[]; bucketMs: number }) {
  const buckets = sensors.flatMap((s) => s.timeline);
  const from = Math.min(...buckets.map((b) => b.bucket_ms));
  const to = Math.max(...buckets.map((b) => b.bucket_ms)) + bucketMs;
  const most = Math.max(...buckets.map((b) => b.events));

  return (
    <div className="flex flex-col gap-3">
      {sensors.map(({ sensor, timeline, events, alerts, high, blocked }) => (
        <div key={sensor} className="flex flex-col gap-1 md:flex-row md:items-end md:gap-4">
          <div className="flex items-baseline gap-2 md:w-36 md:flex-col md:gap-1 shrink-0">
            <span className={`pill ${sensorStyle(sensor).pill}`}>{sensorLabel(sensor)}</span>
            <span className="text-xxs text-faint tabular-nums">
              {compact(events)} {events === 1 ? "event" : "events"}
              {high > 0 && `, ${compact(high)} high`}{blocked > 0 && `, ${compact(blocked)} blocked`}
            </span>
          </div>
          <div
            role="img"
            aria-label={`${sensorLabel(sensor)}: ${events} events, ${alerts} alerts, ${high} high or critical, `
              + `${blocked} blocked, ${dateTimeOf(timeline[0].bucket_ms)} to `
              + dateTimeOf(timeline[timeline.length - 1].bucket_ms + bucketMs)}
            className="relative h-14 md:flex-1 border-b border-line"
          >
            {timeline.map((b) => (
              <div
                key={b.bucket_ms}
                title={`${dateTimeOf(b.bucket_ms)}: ${b.events} events, ${b.alerts} alerts, `
                  + `${b.high} high or critical, ${b.blocked} blocked`}
                className="absolute bottom-0 min-w-[3px] flex flex-col items-center"
                style={{
                  left: `min(${(100 * (b.bucket_ms - from)) / (to - from)}%, 100% - 3px)`,
                  width: `${(100 * bucketMs) / (to - from)}%`,
                  maxWidth: 24,
                }}
              >
                {b.blocked > 0 && <span className="w-1.5 h-1.5 mb-0.5 rounded-full bg-ink" />}
                <span
                  className={clsx("w-full rounded-t-sm",
                                  b.high > 0 ? "bg-danger" : b.alerts > 0 ? "bg-warn" : "bg-faint")}
                  style={{ height: 4 + 40 * Math.sqrt(b.events / most) }}
                />
              </div>
            ))}
          </div>
        </div>
      ))}
      <div className="flex justify-between text-xxs text-faint tabular-nums md:pl-40">
        <span>{dateTimeOf(from)}</span>
        <span>{dateTimeOf(to)}</span>
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xxs text-faint">
        <Key className="bg-danger rounded-sm">High or critical</Key>
        <Key className="bg-warn rounded-sm">Other alerts and scans</Key>
        <Key className="bg-faint rounded-sm">No alert</Key>
        <Key className="bg-ink rounded-full">Blocked by the IPS</Key>
      </div>
    </div>
  );
}

function Key({ className, children }: { className: string; children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={clsx("w-2 h-2", className)} />{children}
    </span>
  );
}
