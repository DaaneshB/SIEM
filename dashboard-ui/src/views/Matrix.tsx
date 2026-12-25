import { api, MatrixCell } from "@/lib/api";
import { useRangePoll } from "@/lib/usePoll";
import { Card, State } from "@/components/ui";
import { clsx } from "clsx";

/**
 * ATT&CK coverage, observed only.
 *
 * Deliberately not the full enterprise matrix with everything greyed out:
 * a 14-by-200 grid of empty cells communicates nothing about this estate
 * and invites the reading that unlit cells were checked and found clean.
 * What is shown is what the sensors actually produced, grouped by tactic.
 */
export function Matrix() {
  const { data, error, loading } = useRangePoll((window) => api.attackMatrix({ window }), 15000);
  const cells: MatrixCell[] = Array.isArray(data) ? data : data?.observed ?? [];
  const byTactic = new Map<string, MatrixCell[]>();
  for (const cell of cells) {
    const key = cell.tactic_uid ?? "unmapped";
    const list = byTactic.get(key) ?? [];
    list.push(cell);
    byTactic.set(key, list);
  }
  const max = Math.max(1, ...cells.map((c) => c.n));

  return (
    <State loading={loading && !data} error={error}>
      <State empty={cells.length === 0}>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {[...byTactic.entries()].map(([tactic, list]) => (
            <Card key={tactic} title={TACTICS[tactic] ?? tactic}>
              <div className="flex flex-col gap-1.5">
                {list.sort((a, b) => b.n - a.n).map((cell) => (
                  <div
                    key={`${cell.technique_uid}-${cell.attack_class}`}
                    className={clsx(
                      "flex items-center justify-between gap-2 rounded-lg px-2.5 py-2",
                      cell.alerts > 0 ? "bg-danger/10" : "bg-raised",
                    )}
                    style={{ opacity: 0.55 + 0.45 * (cell.n / max) }}
                  >
                    <div className="min-w-0">
                      <p className="text-[13px] truncate">
                        {cell.attack_class?.replace(/_/g, " ") ?? "--"}
                      </p>
                      <p className="font-mono text-xxs text-faint">
                        {cell.technique_uid ?? "untagged"}
                      </p>
                    </div>
                    <div className="text-right shrink-0">
                      <p className="text-[13px] tabular-nums">{cell.n}</p>
                      {cell.alerts > 0 && (
                        <p className="text-xxs text-danger tabular-nums">{cell.alerts} alert</p>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          ))}
        </div>
        <p className="text-xxs text-faint mt-4">
          Observed techniques only. An absent technique means nothing was
          seen, not that it was ruled out.
        </p>
      </State>
    </State>
  );
}

const TACTICS: Record<string, string> = {
  TA0001: "Initial Access",
  TA0002: "Execution",
  TA0003: "Persistence",
  TA0004: "Privilege Escalation",
  TA0005: "Defense Evasion",
  TA0006: "Credential Access",
  TA0007: "Discovery",
  TA0008: "Lateral Movement",
  TA0009: "Collection",
  TA0010: "Exfiltration",
  TA0011: "Command and Control",
  TA0040: "Impact",
  TA0043: "Reconnaissance",
  unmapped: "Unmapped",
};
