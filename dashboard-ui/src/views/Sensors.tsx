import { api, SensorHealth } from "@/lib/api";
import { useRoute } from "@/lib/route";
import { useRangePoll } from "@/lib/usePoll";
import { Card, State, Table } from "@/components/ui";
import { compact, dateTimeOf, sinceOf } from "@/lib/format";
import { sensorStyle } from "@/lib/sensors";
import { clsx } from "clsx";

const TONE: Record<SensorHealth["status"], string> = {
  healthy: "bg-ok/10 text-ok",
  degraded: "bg-warn/10 text-warn",
  stale: "bg-danger/10 text-danger",
  down: "bg-danger/10 text-danger",
  unreachable: "bg-danger/10 text-danger",
  quiet: "bg-warn/10 text-warn",
  unknown: "bg-faint/10 text-faint",
};

/**
 * Per-sensor liveness and error counters.
 *
 * "stale" is the status that matters and the one a naive dashboard omits: a
 * sensor reporting zero events looks identical to a sensor that died,
 * unless silence is itself tracked. Silent time is shown next to the status
 * for exactly that reason.
 */
export function Sensors() {
  const { data, error, loading } = useRangePoll((window) => api.health(window), 10000);
  const { range } = useRoute();
  const sensors = data?.sensors ?? [];

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {sensors.map((s) => (
          <div key={s.sensor}
               className={clsx("card p-4 flex flex-col gap-2.5 border-l-4 min-h-[128px] justify-center",
                               sensorStyle(s.sensor).edge)}>
            <div className="flex items-center justify-between gap-2">
              <span className={clsx("pill text-[12px]", sensorStyle(s.sensor).pill)}>
                {s.sensor}
              </span>
              <span className={clsx("pill", TONE[s.status])}>{s.status}</span>
            </div>
            <p className="text-xxs text-faint">
              Last event {sinceOf(s.silent_seconds)}
            </p>
            {/* Larger than the surrounding body text: these are the two
                numbers the card exists to show, and at 11px they were
                losing to the labels beside them. */}
            <div className="flex items-end gap-5 tabular-nums">
              <div>
                <p className="text-[20px] font-semibold leading-none">{compact(s.events)}</p>
                <p className="label mt-1">events</p>
              </div>
              <div>
                <p className="text-[20px] font-semibold leading-none text-danger">
                  {compact(s.alerts)}
                </p>
                <p className="label mt-1">alerts</p>
              </div>
              {s.errors > 0 && (
                <div>
                  <p className="text-[20px] font-semibold leading-none text-warn">{s.errors}</p>
                  <p className="label mt-1">errors</p>
                </div>
              )}
            </div>
          </div>
        ))}
      </div>

      <Card title="Sensor detail">
        <State loading={loading && !data} error={error} empty={sensors.length === 0}
               emptyText="No sensor has reported yet">
          <Table head={["Sensor", "Status", "Silent", "Last event", "Events", "Alerts", "Errors", "Block failures", "Packet drops", "Restarts"]}>
            {sensors.map((s) => (
              <tr key={s.sensor} className="hover:bg-raised/60">
                <td className="td">
                  <span className={clsx("pill", sensorStyle(s.sensor).pill)}>{s.sensor}</span>
                </td>
                <td className="td"><span className={clsx("pill", TONE[s.status])}>{s.status}</span></td>
                <td className="td text-xxs">{sinceOf(s.silent_seconds)}</td>
                <td className="td font-mono text-xxs whitespace-nowrap">{dateTimeOf(s.last_event_ms)}</td>
                <td className="td tabular-nums">{compact(s.events)}</td>
                <td className="td tabular-nums text-danger">{compact(s.alerts)}</td>
                <td className="td tabular-nums">{s.errors}</td>
                <td className="td tabular-nums">{s.block_failures}</td>
                <td className="td tabular-nums">{s.packet_drops ?? 0}</td>
                <td className="td tabular-nums">{s.restarts}</td>
              </tr>
            ))}
          </Table>
          <p className="text-xxs text-faint mt-6">
            Counts cover what is {range.phrase}. Status and times are always
            the latest.
          </p>
        </State>
      </Card>
    </div>
  );
}
