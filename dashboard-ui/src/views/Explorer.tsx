import { useState } from "react";
import { api, EventRow, Filters } from "@/lib/api";
import { setParam, useRoute } from "@/lib/route";
import { usePoll, useRangePoll } from "@/lib/usePoll";
import { Card, Pill, State, Table } from "@/components/ui";
import { EventDrawer } from "@/components/EventDrawer";
import { REQUEST_HEAD, RequestCells } from "@/components/RequestCells";
import { sensorStyle } from "@/lib/sensors";
import { SEVERITY, severityTone, dateTimeOf, titleOf } from "@/lib/format";

const PAGE = 100;

/** Filter, page, and open one event's full OCSF record. */
export function Explorer() {
  const { params, range } = useRoute();
  // Kept in the address, so a drill-down from Correlation or Honeypot arrives
  // with the source IP applied, and a reload keeps what was chosen here.
  const filters: Filters = {
    source: params.get("source") ?? undefined,
    attack_class: params.get("attack_class") ?? undefined,
    src_ip: params.get("src_ip") ?? undefined,
    min_severity: params.has("min_severity") ? Number(params.get("min_severity")) : undefined,
  };
  // An offset belongs to the list it was reached in: page 3 of 30 days is not
  // page 3 of the last hour.
  const list = `${range.id}?${params}`;
  const [paged, setPaged] = useState({ list, offset: 0 });
  const offset = paged.list === list ? paged.offset : 0;
  const setOffset = (next: number) => setPaged({ list, offset: next });
  const [selected, setSelected] = useState<string | null>(null);

  const options = usePoll<Record<string, string[]>>(() => api.filters(), 0);
  const page = useRangePoll<EventRow[]>(
    (window) => api.events({ ...filters, window, limit: PAGE, offset }),
    10000,
    [list, offset],
  );

  const rows = page.data ?? [];

  return (
    <div className="flex flex-col gap-4">
      <Card title="Filters">
        <div className="flex flex-wrap gap-3">
          <Select label="Sensor" value={filters.source ?? ""}
                  options={options.data?.sources ?? []} onChange={(v) => setParam("source", v)} />
          <Select label="Attack class" value={filters.attack_class ?? ""}
                  options={options.data?.attack_classes ?? []} onChange={(v) => setParam("attack_class", v)} />
          <label className="flex flex-col gap-1">
            <span className="label">Min severity</span>
            <select value={filters.min_severity ?? ""}
                    onChange={(e) => setParam("min_severity", e.target.value)}
                    className="input">
              <option value="">Any</option>
              {[1, 2, 3, 4, 5].map((id) => (
                <option key={id} value={id}>{SEVERITY[id].label}</option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="label">Source IP</span>
            <input value={filters.src_ip ?? ""} placeholder="any"
                   onChange={(e) => setParam("src_ip", e.target.value.trim())}
                   className="input font-mono" />
          </label>
        </div>
      </Card>

      <Card
        title={`Events${rows.length === PAGE ? ` ${offset + 1}–${offset + PAGE}` : ""}`}
        action={
          <div className="flex items-center gap-2">
            <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}
                    className="pill py-1.5 md:py-0.5 bg-raised text-muted disabled:opacity-40">Previous</button>
            <button disabled={rows.length < PAGE} onClick={() => setOffset(offset + PAGE)}
                    className="pill py-1.5 md:py-0.5 bg-raised text-muted disabled:opacity-40">Next</button>
          </div>
        }
      >
        <State loading={page.loading && !page.data} error={page.error} empty={rows.length === 0}
               emptyText={offset > 0 ? "No more events"
                 : params.toString() ? `No match for these filters ${range.phrase}` : undefined}>
          <Table head={["Time", "Severity", "Source IP", "Port", "Class", "Attack class", ...REQUEST_HEAD, "Sensor"]}>
            {rows.map((row) => (
              <tr key={row.uid} onClick={() => setSelected(row.uid)}
                  className="hover:bg-raised/60 cursor-pointer">
                <td className="td font-mono text-xxs whitespace-nowrap">{dateTimeOf(row.time_ms)}</td>
                <td className="td">
                  <Pill tone={severityTone(row.severity_id)}>
                    {SEVERITY[row.severity_id]?.label ?? "?"}
                  </Pill>
                </td>
                <td className="td font-mono text-xxs">{row.src_ip ?? "--"}</td>
                <td className="td tabular-nums">{row.dst_port ?? "--"}</td>
                <td className="td">{row.class_name}</td>
                <td className="td">{titleOf(row.attack_class)}</td>
                <RequestCells row={row} />
                <td className="td">
                  <span className={`pill ${sensorStyle(row.source).pill}`}>{row.source}</span>
                </td>
              </tr>
            ))}
          </Table>
        </State>
      </Card>

      {selected && <EventDrawer uid={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

function Select({ label, value, options, onChange }: {
  label: string; value: string; options: string[]; onChange: (v: string) => void;
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className="label">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} className="input">
        <option value="">Any</option>
        {options.map((o) => <option key={o} value={o}>{o}</option>)}
      </select>
    </label>
  );
}
