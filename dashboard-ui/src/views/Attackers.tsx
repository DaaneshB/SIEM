import { clsx } from "clsx";
import { ArrowDown } from "lucide-react";
import { api, AttackerList, AttackerRow, AttackerSort } from "@/lib/api";
import { count, whenOf } from "@/lib/format";
import { linkTo, openView, setParams, useRoute } from "@/lib/route";
import { sensorLabel, sensorStyle } from "@/lib/sensors";
import { useRangePoll } from "@/lib/usePoll";
import { Address } from "@/components/Address";
import { Card, Chip, Outdated, State } from "@/components/ui";

const SORTS: Record<AttackerSort, string> = { sensors: "Sensors", high: "High alerts", last: "Last seen" };

/**
 * Who caused an alert. Those that several sensors saw come first: each sensor
 * sees a part, and only a shared schema can say that one host did all of it.
 */
export function Attackers() {
  const { params, range } = useRoute();
  const sort = (Object.keys(SORTS) as AttackerSort[]).find((s) => s === params.get("sort")) ?? "sensors";
  const country = params.get("country") ?? undefined;
  const { data, error, loading } = useRangePoll<AttackerList>(
    (window) => api.attackers(sort, window, country), 15000, [sort, country]);
  const rows = data?.attackers ?? [];
  const by = { sort, onSort: (next: AttackerSort) => setParams({ sort: next === "sensors" ? "" : next }) };

  return (
    <Card title={data ? `${count(data.total)} ${data.total === 1 ? "address" : "addresses"}` : "Addresses"} action={
      <div className="flex flex-wrap items-center gap-3">
        {country && (
          <Chip name="country" onRemove={() => setParams({ country: "" })}>{data?.country ?? country}</Chip>
        )}
        {data && data.several > 0 && (
          <span className="text-[13px] text-muted">{count(data.several)} seen by several sensors</span>
        )}
        {/* Where it is narrow the column to sort by may not be there. */}
        <label className="lg:hidden flex items-center gap-2 text-[13px] text-muted">
          Sort by
          <select value={sort} onChange={(event) => by.onSort(event.target.value as AttackerSort)}
                  className="h-11 px-3 rounded-xl bg-raised text-ink">
            {Object.entries(SORTS).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </select>
        </label>
      </div>
    }>
      <Outdated error={error} />
      <div className="overflow-x-auto -mx-5 -mb-5">
        <table className="w-full border-collapse">
          <thead>
            <tr>
              <th className="th-cell">Address</th>
              <th className="th-cell hidden xl:table-cell">Country</th>
              <Sortable {...by} id="sensors" className="hidden lg:table-cell" />
              <Sortable {...by} id="high" />
              <th className="th-cell hidden lg:table-cell">Alerts over time</th>
              <Sortable {...by} id="last" />
              <th className="th-cell hidden lg:table-cell">Blocked by the IPS</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => <Row key={row.src_ip} row={row} />)}
            {/* In the table, so that its header stays while it is sorted. */}
            {rows.length === 0 && (
              <tr>
                <td colSpan={7}>
                  <State loading={loading} error={error} empty emptyText={`No address ${country ? "from there " : ""}caused an alert ${range.phrase}`}>
                    {null}
                  </State>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {data && data.total > rows.length && (
        <p className="text-xxs text-muted mt-8">The first {rows.length} of {count(data.total)}.</p>
      )}
    </Card>
  );
}

function Sortable({ id, sort, onSort, className }: {
  id: AttackerSort; sort: AttackerSort; onSort: (id: AttackerSort) => void; className?: string;
}) {
  const on = id === sort;
  return (
    <th className={clsx("th-cell", className)} aria-sort={on ? "descending" : undefined}>
      <button type="button" onClick={() => onSort(id)} title={`Sort by: ${SORTS[id]}`}
              className={clsx("inline-flex items-center gap-1 max-md:py-2 hover:text-ink", on && "text-ink font-semibold")}>
        {SORTS[id]}<ArrowDown size={12} aria-hidden className={clsx(!on && "opacity-0")} />
      </button>
    </th>
  );
}

function Row({ row }: { row: AttackerRow }) {
  const sensors = row.sources.map((s) => (
    <span key={s} className={`pill ${sensorStyle(s).pill}`}>{sensorLabel(s)}</span>
  ));
  return (
    <tr onClick={() => openView("attacker", { src_ip: row.src_ip })} className="hover:bg-raised/60 cursor-pointer">
      <td className="td">
        <Address ip={row.src_ip} className="inline-block max-lg:py-1.5" />
        <span className="lg:hidden flex flex-wrap gap-1 mt-0.5">
          {sensors}
          {row.last_block_ms != null && <span className="pill bg-ok/15 text-ok">Blocked</span>}
        </span>
      </td>
      <td className="td hidden xl:table-cell">{row.place}</td>
      <td className="td hidden lg:table-cell"><span className="flex flex-wrap gap-1">{sensors}</span></td>
      <td className="td tabular-nums">
        <span className={clsx("font-semibold", row.high > 0 && "text-danger")}>{count(row.high)}</span>
        <span className="text-xxs text-muted whitespace-nowrap"> of {count(row.alerts)}</span>
      </td>
      <td className="td hidden lg:table-cell"><Activity row={row} /></td>
      <td className="td text-muted tabular-nums whitespace-nowrap">{whenOf(row.last_ms)}</td>
      <td className="td hidden lg:table-cell whitespace-nowrap">
        {row.last_block_ms == null ? <span className="text-muted">No</span>
          : <span className="pill bg-ok/15 text-ok">{whenOf(row.last_block_ms)}</span>}
      </td>
    </tr>
  );
}

/** When it was active in the time range, on a scale of its own. Opens its
 * alerts: a bar is too narrow to aim at. */
function Activity({ row: { src_ip, activity } }: { row: AttackerRow }) {
  const most = Math.max(...activity.map((bar) => bar.alerts));
  return (
    <a href={linkTo("events", { src_ip, min_severity: "1" })} onClick={(event) => event.stopPropagation()}
       aria-label={`Alerts from ${src_ip}`} title="Open its alerts"
       className="flex items-end gap-px w-[143px] h-7 border-b border-line hover:border-link">
      {activity.map((bar, i) => (
        <span key={i} className={clsx("w-[5px] rounded-t-[1px]", bar.high > 0 ? "bg-danger" : "bg-accent")}
              style={{ height: bar.alerts ? `${Math.max(12, (100 * bar.alerts) / most)}%` : 0 }} />
      ))}
    </a>
  );
}
