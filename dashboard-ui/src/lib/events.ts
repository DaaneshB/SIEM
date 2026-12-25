import { EventRow, Filters } from "@/lib/api";
import { openView } from "@/lib/route";

/** The IPS log line that says a block took effect. Never an alert itself: the
 * hit has a line of its own. */
export function isBlock(row: EventRow): boolean {
  return row.source === "ips" && !row.is_alert && row.disposition === "Blocked";
}

/** Whether the server would have sent `row` for these filters. For the
 * stream, which sends everything. Not for `kinds` or an exact period, which a
 * live list never has. */
export function matches(row: EventRow, f: Filters): boolean {
  return (!f.alerts_only || row.is_alert)
    && (!f.blocks_only || isBlock(row))
    && (!f.min_severity || row.severity_id >= f.min_severity)
    && (!f.source || row.source === f.source)
    && (!f.attack_class || row.attack_class === f.attack_class)
    && (!f.src_ip || row.src_ip === f.src_ip)
    && (f.dst_port === undefined || row.dst_port === f.dst_port)
    // The stream sends what was just stored, which can be an old log.
    && (!f.window || row.time_ms >= Date.now() - f.window * 60_000);
}

/** As long as the server waits for one, see `block_line_for`. */
const BLOCK_FOLLOWS_MS = 10_000;

/** Both lists as one, newest first and no more than `most`. An event in both
 * is there once, and marked as blocked if either says so. */
export function merge(some: EventRow[], others: EventRow[], most: number): EventRow[] {
  const rows = new Map(others.map((row) => [row.uid, row]));
  for (const row of some) {
    rows.set(row.uid, { ...row, blocked: row.blocked || rows.get(row.uid)?.blocked });
  }
  return [...rows.values()].sort((a, b) => b.time_ms - a.time_ms).slice(0, most);
}

/** Marks the alert that `block` answers. False if it is not in `rows`. */
export function markBlocked(rows: EventRow[], block: EventRow): boolean {
  const at = rows.findIndex((row) => row.source === "ips" && row.is_alert
    && row.src_ip === block.src_ip && row.rule_name === block.rule_name && row.dst_port === block.dst_port
    && row.time_ms <= block.time_ms && row.time_ms >= block.time_ms - BLOCK_FOLLOWS_MS);
  if (at >= 0) rows[at] = { ...rows[at], blocked: true };
  return at >= 0;
}

/**
 * Open the events of one bar, of `seconds`, in a chart.
 *
 * The first bar can begin before `since`, where the time range did, and then
 * counts only what is in it. The last one has no end, as it also holds events
 * from a clock that is ahead.
 */
export function openBar(bar: { from: number; seconds: number; last?: boolean }, since: number,
                        filters: Record<string, string>) {
  openView("events", {
    ...filters, since_ms: String(Math.max(bar.from, since)),
    ...(!bar.last && { until_ms: String(bar.from + bar.seconds * 1000 - 1) }),
  });
}
