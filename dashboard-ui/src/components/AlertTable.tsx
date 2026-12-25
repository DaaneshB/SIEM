import { ComponentProps, useState } from "react";
import { clsx } from "clsx";
import { EventRow } from "@/lib/api";
import { PORT_NAMES, whenOf, titleOf } from "@/lib/format";
import { isBlock } from "@/lib/events";
import { useArrivals } from "@/lib/motion";
import { useRoute } from "@/lib/route";
import { sensorLabel, sensorStyle } from "@/lib/sensors";
import { Address } from "@/components/Address";
import { EventDrawer } from "@/components/EventDrawer";
import { Severity, State, Table } from "@/components/ui";

/** What reached the sensor: the request, or else the door it came to. */
function sentTo(row: EventRow): string {
  if (row.http_path) return `${row.http_method ?? ""} ${row.http_path}`.trim();
  if (row.dst_port == null) return "--";
  const name = PORT_NAMES[row.dst_port];
  return name ? `${name}, port ${row.dst_port}` : `Port ${row.dst_port}`;
}

const attackOf = (row: EventRow) => (row.attack_class ? titleOf(row.attack_class) : row.class_name);

/**
 * Events of any kind, each opening its record. Where it is narrow, a list
 * instead of a table to push sideways.
 *
 * It takes the props of `State` and not a place inside one, because the open
 * record has to survive a refresh that fails.
 *
 * `dense` is for the page to search in: more rows, and the seconds.
 * `hideAddress` is for the page about one address, which shows seconds too:
 * an attack is often over in a minute.
 */
export function AlertTable({ rows, hideAddress = false, dense = false, ...state }: {
  rows: EventRow[]; hideAddress?: boolean; dense?: boolean;
} & Omit<ComponentProps<typeof State>, "children" | "empty">) {
  const { range } = useRoute();
  const [selected, setSelected] = useState<string | null>(null);
  const when = (row: EventRow) => whenOf(row.time_ms, hideAddress || dense);
  const nameOf = (row: EventRow) => `${when(row)}, ${attackOf(row)} from ${row.src_ip ?? "an unknown address"}, open`;
  const td = clsx("td", dense ? "py-1" : "py-3");
  const marks = (row: EventRow) => ({ ...row, blocked: row.blocked || isBlock(row) });
  const fresh = useArrivals(rows.map((row) => row.uid), range.id);

  return (
    <>
      <State {...state} empty={rows.length === 0}>
        <div className="hidden lg:block">
          <Table head={["Time", "Severity", ...(hideAddress ? [] : ["Address"]), "Attack", "What was sent", "Status", "Sensor"]}>
            {rows.map((row) => (
              <tr key={row.uid} onClick={() => setSelected(row.uid)}
                  className={clsx("hover:bg-raised/60 cursor-pointer", fresh.has(row.uid) && "arrive")}>
                <td className={clsx(td, "text-muted tabular-nums whitespace-nowrap")}>
                  {/* The row takes the click; this is for the keyboard. */}
                  <button type="button" aria-haspopup="dialog" aria-label={nameOf(row)}>{when(row)}</button>
                </td>
                <td className={clsx(td, "whitespace-nowrap")}><Severity row={marks(row)} /></td>
                {!hideAddress && <td className={td}><Address ip={row.src_ip} /></td>}
                <td className={clsx(td, "xl:whitespace-nowrap")}>{attackOf(row)}</td>
                <td className={clsx(td, "font-mono text-muted w-full max-w-0 min-w-[150px] truncate")} title={sentTo(row)}>
                  {sentTo(row)}
                </td>
                <td className={clsx(td, "text-muted tabular-nums")}>{row.http_status ?? "--"}</td>
                <td className={td}>
                  <span className={`pill ${sensorStyle(row.source).pill}`}>{sensorLabel(row.source)}</span>
                </td>
              </tr>
            ))}
          </Table>
        </div>
        <ul className="lg:hidden -mx-5 -mb-5">
          {rows.map((row) => (
            <li key={row.uid} onClick={() => setSelected(row.uid)}
                className={clsx("flex items-start justify-between gap-3 px-5 py-3 border-t border-line cursor-pointer",
                                fresh.has(row.uid) && "arrive")}>
              <div className="min-w-0">
                <button type="button" aria-haspopup="dialog" aria-label={nameOf(row)} className="text-[15px] font-semibold text-left">
                  {attackOf(row)}
                </button>
                <p className="font-mono text-xxs text-muted truncate">
                  {row.http_status != null && `${row.http_status} `}{sentTo(row)}
                </p>
                {!hideAddress && <Address ip={row.src_ip} className="inline-block py-2 -my-1 text-[13px]" />}
              </div>
              <div className="shrink-0 flex flex-col items-end gap-1 text-right">
                <Severity row={marks(row)} />
                <span className="text-xxs text-muted tabular-nums">{when(row)}</span>
              </div>
            </li>
          ))}
        </ul>
      </State>
      {selected && <EventDrawer uid={selected} onClose={() => setSelected(null)} />}
    </>
  );
}
