import { EventRow } from "@/lib/api";

/** Column names for RequestCells, in the same order. */
export const REQUEST_HEAD = ["Request", "Status"];

/** The HTTP request and its status. "--" for events that are not requests. */
export function RequestCells({ row }: { row: EventRow }) {
  const request = row.http_path ? `${row.http_method ?? ""} ${row.http_path}` : null;
  return (
    <>
      <td className="td font-mono text-xxs max-w-[140px] xl:max-w-[230px] truncate"
          title={request ?? undefined}>
        {request ?? "--"}
      </td>
      <td className="td tabular-nums">{row.http_status ?? "--"}</td>
    </>
  );
}
