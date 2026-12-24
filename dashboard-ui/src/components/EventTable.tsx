import { ComponentProps, useState } from "react";
import { EventRow } from "@/lib/api";
import { SEVERITY, dateTimeOf, severityTone, titleOf } from "@/lib/format";
import { sensorLabel, sensorStyle } from "@/lib/sensors";
import { Address } from "@/components/Address";
import { EventDrawer } from "@/components/EventDrawer";
import { REQUEST_HEAD, RequestCells } from "@/components/RequestCells";
import { Pill, State, Table } from "@/components/ui";

/**
 * Events of any kind, each opening its record.
 *
 * It takes the props of `State` and not a place inside one, because the open
 * record has to survive a refresh that fails.
 */
export function EventTable({ rows, ...state }: {
  rows: EventRow[];
} & Omit<ComponentProps<typeof State>, "children" | "empty">) {
  const [selected, setSelected] = useState<string | null>(null);
  return (
    <>
      <State {...state} empty={rows.length === 0}>
        <Table head={["Time", "Severity", "Source IP", "Port", "Class", "Attack class", ...REQUEST_HEAD, "Sensor"]}>
          {rows.map((row) => (
            <tr key={row.uid} onClick={() => setSelected(row.uid)}
                className="hover:bg-raised/60 cursor-pointer">
              <td className="td font-mono text-xxs whitespace-nowrap">
                {/* The row takes the click; this is for the keyboard. */}
                <button type="button" aria-haspopup="dialog">{dateTimeOf(row.time_ms)}</button>
              </td>
              <td className="td">
                <Pill tone={severityTone(row.severity_id)}>
                  {SEVERITY[row.severity_id]?.label ?? "?"}
                </Pill>
              </td>
              <td className="td text-xxs"><Address ip={row.src_ip} /></td>
              <td className="td tabular-nums">{row.dst_port ?? "--"}</td>
              <td className="td">{row.class_name}</td>
              <td className="td">{titleOf(row.attack_class)}</td>
              <RequestCells row={row} />
              <td className="td">
                <span className={`pill ${sensorStyle(row.source).pill}`}>{sensorLabel(row.source)}</span>
              </td>
            </tr>
          ))}
        </Table>
      </State>
      {selected && <EventDrawer uid={selected} onClose={() => setSelected(null)} />}
    </>
  );
}
