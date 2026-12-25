import { clsx } from "clsx";
import { CircleCheck, TriangleAlert } from "lucide-react";
import { api, SensorHealth } from "@/lib/api";
import { compact, count, dateTimeOf, sinceOf } from "@/lib/format";
import { linkTo, useRoute } from "@/lib/route";
import { isMild, problemOf, sensorLabel, sensorStyle } from "@/lib/sensors";
import { useRangePoll } from "@/lib/usePoll";
import { Card, Outdated, State, Table } from "@/components/ui";

const WORDS: Record<SensorHealth["status"], string> = {
  healthy: "Healthy", degraded: "Problem", stale: "Silent", down: "Down",
  unreachable: "Out of reach", quiet: "Quiet", unknown: "Never reported",
};

const toneOf = (s: SensorHealth) =>
  (s.status === "healthy" ? "bg-ok/15 text-ok" : isMild(s) ? "bg-warn/15 text-warn" : "bg-danger/15 text-danger");
const urgency = (s: SensorHealth) => (s.status === "healthy" ? 2 : isMild(s) ? 1 : 0);

/**
 * Whether each sensor works, those that do not first.
 *
 * Silence is a status of its own: a sensor that died and one with nothing to
 * report both send no events.
 */
export function Sensors() {
  const { range } = useRoute();
  const { data, error, loading } = useRangePoll((window) => api.health(window), 10000);
  const sensors = [...(data?.sensors ?? [])].sort((a, b) => urgency(a) - urgency(b));

  return (
    <State loading={loading && !data} error={sensors.length ? null : error} empty={sensors.length === 0}
           emptyText="No sensor has reported yet">
      <Outdated error={error} />
      <div className="flex flex-col gap-5">
        <ul className="grid grid-cols-1 gap-5 sm:grid-cols-2 xl:grid-cols-4">
          {sensors.map((s) => <Sensor key={s.sensor} sensor={s} />)}
        </ul>
        <Card title="In detail">
          <Table head={["Sensor", "Status", "Last heard", "Last event", "Events", "Alerts", "Errors", "Failed blocks", "Packet drops", "Restarts"]}>
            {sensors.map((s) => (
              <tr key={s.sensor}>
                <td className="td"><span className={clsx("pill", sensorStyle(s.sensor).pill)}>{sensorLabel(s.sensor)}</span></td>
                <td className="td"><span className={clsx("pill", toneOf(s))}>{WORDS[s.status]}</span></td>
                <td className="td whitespace-nowrap">{sinceOf(s.silent_seconds)}</td>
                <td className="td whitespace-nowrap tabular-nums text-muted">{dateTimeOf(s.last_event_ms)}</td>
                <td className="td tabular-nums">{count(s.events)}</td>
                <td className="td tabular-nums">{count(s.alerts)}</td>
                <Failures n={s.errors} />
                <Failures n={s.block_failures} />
                <Failures n={s.packet_drops ?? 0} />
                <td className="td tabular-nums">{count(s.restarts)}</td>
              </tr>
            ))}
          </Table>
          <p className="mt-8 text-xxs text-muted">
            The counts cover what is {range.phrase}. The status and the times are always the latest.
          </p>
        </Card>
      </div>
    </State>
  );
}

function Sensor({ sensor: s }: { sensor: SensorHealth }) {
  const problem = problemOf(s);
  const Icon = problem ? TriangleAlert : CircleCheck;
  // What Cowrie saw is stored as the honeypot's.
  const own = s.events > 0 && s.sensor !== "cowrie";
  return (
    <li className="card p-5 flex flex-col gap-4 min-w-0">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-[18px] font-semibold truncate">{sensorLabel(s.sensor)}</h2>
        <span className={clsx("pill", toneOf(s))}><Icon size={14} aria-hidden />{WORDS[s.status]}</span>
      </div>
      <p className="text-[13px] text-muted break-words">
        {problem ? `It ${problem}` : `Last heard from ${sinceOf(s.silent_seconds)}.`}
      </p>
      <dl className="mt-auto flex items-end gap-6 tabular-nums">
        <Amount label="Events" n={s.events} />
        <Amount label="Alerts" n={s.alerts} />
        {own && (
          <a href={linkTo("events", { tab: "all", source: s.sensor })} aria-label={`Events of ${sensorLabel(s.sensor)}`}
             className="ml-auto text-[13px] text-link hover:underline max-md:py-3 max-md:-my-3">
            See them
          </a>
        )}
      </dl>
    </li>
  );
}

function Amount({ label, n }: { label: string; n: number }) {
  return (
    <div className="flex flex-col-reverse gap-1.5">
      <dt className="text-xxs text-muted">{label}</dt>
      <dd className="text-[28px] font-bold leading-none">{compact(n)}</dd>
    </div>
  );
}

function Failures({ n }: { n: number }) {
  return <td className={clsx("td tabular-nums", n > 0 ? "text-warn font-semibold" : "text-muted")}>{count(n)}</td>;
}
