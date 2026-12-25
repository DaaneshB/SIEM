import { useState } from "react";
import { api, EventRow } from "@/lib/api";
import { setParam, useRoute } from "@/lib/route";
import { useRangePoll } from "@/lib/usePoll";
import { Card, Pill, State, Table } from "@/components/ui";
import { Address } from "@/components/Address";
import { EventDrawer } from "@/components/EventDrawer";
import { REQUEST_HEAD, RequestCells } from "@/components/RequestCells";
import { sensorLabel, sensorStyle } from "@/lib/sensors";
import { SEVERITY, severityTone, dateTimeOf, titleOf } from "@/lib/format";

const LIMIT = 200;

/** Alerts only -- the rows a human is expected to act on. */
export function Detections() {
  const { params, range } = useRoute();
  const minSeverity = Number(params.get("min_severity") ?? 3);
  const [selected, setSelected] = useState<string | null>(null);
  const { data, error, loading } = useRangePoll<EventRow[]>(
    (window) => api.events({
      limit: LIMIT, min_severity: minSeverity, alerts_only: 1, window,
    }),
    8000,
    [minSeverity],
  );
  const alerts = data ?? [];

  return (
    <Card
      title="Detections"
      action={
        <label className="flex items-center gap-2">
          <span className="label">Min severity</span>
          <select
            value={minSeverity}
            onChange={(event) => setParam("min_severity", event.target.value)}
            className="bg-raised border border-line rounded-lg px-2 py-1 text-[13px]"
          >
            {[1, 2, 3, 4, 5].map((id) => (
              <option key={id} value={id}>{SEVERITY[id].label}</option>
            ))}
          </select>
        </label>
      }
    >
      <State loading={loading && !data} error={error} empty={alerts.length === 0}
             emptyText={`No alert at or above this severity ${range.phrase}`}>
        <Table head={["Time", "Severity", "Rule", "Source IP", "Class", ...REQUEST_HEAD, "Action", "Sensor"]}>
          {alerts.map((row) => (
            <tr key={row.uid} onClick={() => setSelected(row.uid)}
                className="hover:bg-raised/60 cursor-pointer">
              <td className="td font-mono text-xxs whitespace-nowrap">{dateTimeOf(row.time_ms)}</td>
              <td className="td">
                <Pill tone={severityTone(row.severity_id)}>
                  {SEVERITY[row.severity_id]?.label ?? "?"}
                </Pill>
              </td>
              <td className="td max-w-[260px] truncate">{row.rule_name ?? "--"}</td>
              <td className="td text-xxs"><Address ip={row.src_ip} /></td>
              <td className="td">{titleOf(row.attack_class)}</td>
              <RequestCells row={row} />
              <td className="td">
                <span className="pill bg-raised text-muted">
                  {row.disposition ?? row.action ?? "--"}
                </span>
              </td>
              <td className="td">
                <span className={`pill ${sensorStyle(row.source).pill}`}>{sensorLabel(row.source)}</span>
              </td>
            </tr>
          ))}
        </Table>
        {alerts.length === LIMIT && (
          <p className="text-xxs text-faint mt-6">
            The newest {LIMIT}. Raise the severity or shorten the time range to
            see others.
          </p>
        )}
      </State>
      {selected && <EventDrawer uid={selected} onClose={() => setSelected(null)} />}
    </Card>
  );
}
