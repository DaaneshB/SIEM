import { ReactNode } from "react";
import { clsx } from "clsx";
import { Lock } from "lucide-react";
import { api, EventRow, SensorActivity, SourceProfile } from "@/lib/api";
import { openBar } from "@/lib/events";
import { compact, count, dateTimeOf, titleOf, whenOf } from "@/lib/format";
import { linkTo, useRoute } from "@/lib/route";
import { sensorLabel, sensorStyle } from "@/lib/sensors";
import { useRangePoll } from "@/lib/usePoll";
import { AlertTable } from "@/components/AlertTable";
import { BarRow, Card, Count, Stat, State, Table } from "@/components/ui";

const NEWEST = 25;

/** Everything the sensors know about one address. */
export function Attacker() {
  const { params, range } = useRoute();
  const ip = params.get("src_ip") ?? "";
  if (!ip) {
    return (
      <Card>
        <State empty emptyText="Search for an address, or click one anywhere in the dashboard">{null}</State>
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
    <div className="flex flex-col gap-5">
      <Card hero>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-3">
          <h2 className="font-mono text-[24px] md:text-[34px] font-medium leading-tight break-all">{ip}</h2>
          {data && <IpsBadge ips={data.ips} />}
        </div>
        <State loading={source.loading && !data} error={source.error}>
          {data && (
            <dl className="grid grid-cols-2 lg:grid-cols-4 gap-x-6 gap-y-4 mt-5">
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
            </dl>
          )}
        </State>
      </Card>

      {data && data.last_ms === null && (
        <Card><State empty emptyText="No sensor has ever seen this address">{null}</State></Card>
      )}

      {data && data.last_ms !== null && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-5">
            <Stat label="Events" value={<Count n={data.stats.total_events} />} tone="ink" />
            <Stat label="High and critical" value={<Count n={data.stats.alert_counts.high} />} tone="danger" />
            <Stat label="Other alerts" value={<Count n={data.stats.alert_counts.other} />} />
            <Stat label="Routine scans" value={<Count n={data.stats.alert_counts.scans} />} tone="scan" />
          </div>

          <Card title="What each sensor saw">
            <State empty={data.sensors.length === 0}>
              <Timeline ip={ip} since={data.since_ms} sensors={data.sensors} bucketMs={data.bucket_seconds * 1000} />
            </State>
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <Card title="Attack types">
              <State empty={classes.length === 0} emptyText={`No attack recognised ${phrase}`}>
                <div className="flex flex-col gap-3.5">
                  {classes.map(([name, n]) => (
                    <BarRow key={name} value={n} max={classes[0][1]}
                            suffix={count(n)} tone="bg-accent" label={
                              <Behind filters={{ src_ip: ip, attack_class: name }}>{titleOf(name)}</Behind>
                            } />
                  ))}
                </div>
              </State>
            </Card>
            <Card title="Ports">
              <State empty={data.stats.top_ports.length === 0} emptyText={`No port recorded ${phrase}`}>
                <Table head={["Port", "Events", "Alerts"]}>
                  {data.stats.top_ports.map((p) => (
                    <tr key={p.port}>
                      <td className="td tabular-nums">
                        <Behind filters={{ src_ip: ip, dst_port: String(p.port) }}>{p.port}</Behind>
                      </td>
                      <td className="td tabular-nums">{compact(p.events)}</td>
                      <td className="td tabular-nums">{compact(p.alerts)}</td>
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

          <Card title="Newest events" action={
            <a href={linkTo("events", { tab: "all", src_ip: ip })} className="text-[13px] text-link hover:underline max-md:py-3 max-md:-my-3">
              All its events
            </a>
          }>
            <AlertTable hideAddress rows={events.data ?? []} error={events.error}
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

/** What the IPS did about this address, whatever the time range. */
function IpsBadge({ ips }: { ips: SourceProfile["ips"] }) {
  if (ips.last_block_ms != null) {
    return (
      <span className="pill bg-ok/15 text-ok text-[14px] font-semibold px-3.5 py-2 whitespace-normal">
        <Lock size={16} aria-hidden /> Last blocked by the IPS {whenOf(ips.last_block_ms)}
      </span>
    );
  }
  const said = ips.last_decision_ms != null
    ? `The IPS last decided to block it ${whenOf(ips.last_decision_ms)}`
    : ips.events > 0 ? "Reported by the IPS, no block recorded" : "Never reported by the IPS";
  return <span className="pill bg-raised text-muted text-[14px] px-3.5 py-2 whitespace-normal">{said}</span>;
}

/** A name in a list or a chart that opens the events it counts. */
function Behind({ filters, children }: { filters: Record<string, string>; children: ReactNode }) {
  return <a href={linkTo("events", { tab: "all", ...filters })} title="See these events"
            className="inline-block max-md:min-w-[44px] max-md:py-3 max-md:-my-3 hover:underline">{children}</a>;
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="label mb-1">{label}</dt>
      <dd className="text-[14px] md:text-[15px] font-semibold break-words">{children}</dd>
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
function Timeline({ ip, since, sensors, bucketMs }: {
  ip: string; since: number; sensors: SensorActivity[]; bucketMs: number;
}) {
  const buckets = sensors.flatMap((s) => s.timeline);
  const from = Math.min(...buckets.map((b) => b.bucket_ms));
  const to = Math.max(...buckets.map((b) => b.bucket_ms)) + bucketMs;
  const short = to - from < 2 * 3_600_000;
  const most = Math.max(...buckets.map((b) => b.events));

  return (
    <div className="flex flex-col gap-3">
      {sensors.map(({ sensor, timeline, events, alerts, high, blocked }) => (
        <div key={sensor} className="flex flex-col gap-1 md:flex-row md:items-end md:gap-4">
          <div className="flex items-baseline gap-2 md:w-36 md:flex-col md:gap-1 shrink-0">
            <Behind filters={{ src_ip: ip, source: sensor }}>
              <span className={`pill ${sensorStyle(sensor).pill}`}>{sensorLabel(sensor)}</span>
            </Behind>
            <span className="text-xxs text-faint tabular-nums">
              {compact(events)} {events === 1 ? "event" : "events"}
              {high > 0 && `, ${compact(high)} high`}{blocked > 0 && `, ${compact(blocked)} blocked`}
            </span>
          </div>
          <div
            role="group"
            onKeyDown={(event) => {
              const bar = document.activeElement;
              const next = event.key === "ArrowRight" ? bar?.nextElementSibling
                : event.key === "ArrowLeft" ? bar?.previousElementSibling : null;
              if (next instanceof HTMLElement) { event.preventDefault(); next.focus(); }
            }}
            aria-label={`${sensorLabel(sensor)}: ${events} events, ${alerts} alerts, ${high} high or critical, `
              + `${blocked} blocked, ${dateTimeOf(timeline[0].bucket_ms)} to `
              + dateTimeOf(timeline[timeline.length - 1].bucket_ms + bucketMs)}
            className="relative h-14 md:flex-1 border-b border-line"
          >
            {timeline.map((b, i) => (
              // One stop for the Tab key, and the arrow keys from there.
              <button
                type="button" tabIndex={i === 0 ? 0 : -1}
                key={b.bucket_ms}
                title={`${dateTimeOf(b.bucket_ms)}: ${b.events} events, ${b.alerts} alerts, `
                  + `${b.high} high or critical, ${b.blocked} blocked. Open them`}
                onClick={() => openBar({ from: b.bucket_ms, seconds: bucketMs / 1000 }, since,
                                       { tab: "all", src_ip: ip, source: sensor })}
                className="absolute bottom-0 min-w-[3px] flex flex-col items-center cursor-pointer hover:opacity-70"
                style={{
                  left: `min(${(100 * (b.bucket_ms - from)) / (to - from)}%, 100% - 3px)`,
                  width: `${(100 * bucketMs) / (to - from)}%`,
                  maxWidth: 24,
                }}
              >
                {b.blocked > 0 && <span className="w-1.5 h-1.5 mb-0.5 rounded-full bg-ink" />}
                <span
                  className={clsx("w-full rounded-t-sm",
                                  b.high > 0 ? "bg-danger" : b.alerts > b.scans ? "bg-accent"
                                    : b.scans > 0 ? "bg-scan" : "bg-faint")}
                  style={{ height: 4 + 40 * Math.sqrt(b.events / most) }}
                />
              </button>
            ))}
          </div>
        </div>
      ))}
      <div className="flex justify-between text-xxs text-faint tabular-nums md:pl-40">
        <span>{whenOf(from, short)}</span>
        <span>{whenOf(to, short)}</span>
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xxs text-faint">
        <Key className="bg-danger rounded-sm">High or critical</Key>
        <Key className="bg-accent rounded-sm">Other alerts</Key>
        <Key className="bg-scan rounded-sm">Routine scans</Key>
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
