import { api, Correlation as Row } from "@/lib/api";
import { usePoll } from "@/lib/usePoll";
import { Card, State, Table } from "@/components/ui";
import { sensorStyle } from "@/lib/sensors";
import { compact, dateTimeOf, titleOf } from "@/lib/format";

/**
 * Addresses seen by more than one sensor.
 *
 * This is the whole argument for a shared schema: the honeypot, the IPS and
 * the log pipeline each see a fragment, and only a common identity makes
 * "the same host did all three of these" expressible. Sorted by sensor
 * count first, because breadth of observation is the signal here, not volume.
 */
export function Correlation() {
  const { data, error, loading } = usePoll(() => api.correlations(), 12000);
  const rows: Row[] = Array.isArray(data) ? data : data?.correlations ?? [];
  const multi = rows.filter((r) => r.sensors > 1)
    .sort((a, b) => b.sensors - a.sensors || b.events - a.events);

  return (
    <div className="flex flex-col gap-4">
      <Card title="Cross-sensor correlation">
        <p className="text-xxs text-faint mb-3">
          Source addresses observed by two or more sensors in the same
          window. {rows.length - multi.length} single-sensor source
          {rows.length - multi.length === 1 ? "" : "s"} hidden.
        </p>
        <State loading={loading && !data} error={error} empty={multi.length === 0}>
          <Table head={["Source IP", "Sensors", "Seen by", "Attack classes", "Events", "Alerts", "First", "Last"]}>
            {multi.map((row) => (
              /* Drill-down, not an OCSF drawer: a correlation row is an
                 aggregate over many events, so there is no single record
                 behind it. Opening one would misrepresent what the reader
                 clicked. The explorer, filtered to this address, is the
                 honest destination. */
              <tr key={row.src_ip}
                  onClick={() => { window.location.hash = `/explorer?src_ip=${row.src_ip}`; }}
                  className="hover:bg-raised/60 cursor-pointer">
                <td className="td font-mono text-xxs">{row.src_ip}</td>
                <td className="td tabular-nums font-medium">{row.sensors}</td>
                <td className="td">
                  <div className="flex flex-wrap gap-1">
                    {row.sources.map((s) => (
                      <span key={s} className={`pill ${sensorStyle(s).pill}`}>{s}</span>
                    ))}
                  </div>
                </td>
                <td className="td max-w-[220px]">
                  <div className="flex flex-wrap gap-1">
                    {row.attack_classes.map((c) => (
                      <span key={c} className="pill bg-raised text-muted">{titleOf(c)}</span>
                    ))}
                  </div>
                </td>
                <td className="td tabular-nums">{compact(row.events)}</td>
                <td className="td tabular-nums text-danger">{compact(row.alerts)}</td>
                <td className="td font-mono text-xxs whitespace-nowrap">{dateTimeOf(row.first_ms)}</td>
                <td className="td font-mono text-xxs whitespace-nowrap">{dateTimeOf(row.last_ms)}</td>
              </tr>
            ))}
          </Table>
        </State>
      </Card>
    </div>
  );
}
