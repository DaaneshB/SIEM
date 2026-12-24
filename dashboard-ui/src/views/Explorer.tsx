import { useState } from "react";
import { api, EventRow, Filters } from "@/lib/api";
import { usePoll } from "@/lib/usePoll";
import { Card, Pill, State, Table } from "@/components/ui";
import { EventDrawer } from "@/components/EventDrawer";
import { REQUEST_HEAD, RequestCells } from "@/components/RequestCells";
import { sensorStyle } from "@/lib/sensors";
import { SEVERITY, severityTone, dateTimeOf, titleOf } from "@/lib/format";

const PAGE = 100;

/** Filter, page, and open one event's full OCSF record. */
export function Explorer() {
  // Seeded from the hash so a drill-down from Correlation or Honeypot
  // arrives with the address already applied, rather than dropping the
  // reader into an unfiltered list and making them retype it.
  const [filters, setFilters] = useState<Filters>(() => {
    const params = new URLSearchParams(window.location.hash.split("?")[1] ?? "");
    const srcIp = params.get("src_ip");
    return srcIp ? { src_ip: srcIp } : {};
  });
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);

  const options = usePoll<Record<string, string[]>>(() => api.filters(), 0);
  const page = usePoll<EventRow[]>(
    () => api.events({ ...filters, limit: PAGE, offset }),
    10000,
    [JSON.stringify(filters), offset],
  );

  const set = (key: keyof Filters, value: string) => {
    setOffset(0);
    setFilters((prev) => {
      const next = { ...prev };
      if (!value) delete next[key];
      else (next as Record<string, unknown>)[key] = key === "min_severity" ? Number(value) : value;
      return next;
    });
  };

  const rows = page.data ?? [];

  return (
    <div className="flex flex-col gap-4">
      <Card title="Filters">
        <div className="flex flex-wrap gap-3">
          <Select label="Sensor" value={filters.source ?? ""}
                  options={options.data?.sources ?? []} onChange={(v) => set("source", v)} />
          <Select label="Attack class" value={filters.attack_class ?? ""}
                  options={options.data?.attack_classes ?? []} onChange={(v) => set("attack_class", v)} />
          <label className="flex flex-col gap-1">
            <span className="label">Min severity</span>
            <select value={filters.min_severity ?? ""}
                    onChange={(e) => set("min_severity", e.target.value)}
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
                   onChange={(e) => set("src_ip", e.target.value.trim())}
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
        <State loading={page.loading && !page.data} error={page.error} empty={rows.length === 0}>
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
