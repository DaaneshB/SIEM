import { api, MatrixCell, MatrixData } from "@/lib/api";
import { compact, count, titleOf } from "@/lib/format";
import { linkTo } from "@/lib/route";
import { useRangePoll } from "@/lib/usePoll";
import { Card, Outdated, State } from "@/components/ui";

/** As ATT&CK orders them: how an attack goes on. */
const TACTICS = new Map(Object.entries({
  TA0043: "Reconnaissance",
  TA0042: "Resource Development",
  TA0001: "Initial Access",
  TA0002: "Execution",
  TA0003: "Persistence",
  TA0004: "Privilege Escalation",
  TA0005: "Defense Evasion",
  TA0006: "Credential Access",
  TA0007: "Discovery",
  TA0008: "Lateral Movement",
  TA0009: "Collection",
  TA0011: "Command and Control",
  TA0010: "Exfiltration",
  TA0040: "Impact",
}));

/** The fill of the most common one. More, and its text is hard to read. */
const HOTTEST = 0.6;
const fill = (part: number) => `rgb(var(--accent) / ${(0.08 + (HOTTEST - 0.08) * part).toFixed(2)})`;

/**
 * The techniques that were seen, in a column for each tactic.
 *
 * Not the whole of ATT&CK with the rest in grey: hundreds of empty cells say
 * nothing about this network, and look as if somebody had checked them.
 */
export function Matrix() {
  const { data, error, loading } = useRangePoll<MatrixData>((window) => api.attackMatrix({ window }), 15000);
  const cells = data?.observed ?? [];
  const most = Math.max(1, ...cells.map((c) => c.n));
  const names = new Map(data?.taxonomy.map((t) => [t.technique_uid, t.technique_name]));
  const order = [...TACTICS.keys()];
  const tactics = [...new Set(cells.map((c) => c.tactic_uid ?? ""))]
    // One that is not in the list comes last.
    .sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99));

  return (
    <State loading={loading && !data} error={cells.length ? null : error} empty={cells.length === 0}>
      <Outdated error={error} />
      <Card title="Techniques seen, by tactic" action={
        <span className="flex items-center gap-2 text-xxs text-muted">
          Fewer events
          <span className="w-24 h-2.5 rounded-full" style={{ background: `linear-gradient(90deg, ${fill(0)}, ${fill(1)})` }} />
          More
        </span>
      }>
        {/* The names share a row, so the columns begin at one height. */}
        <div className="grid gap-x-3 gap-y-6 md:grid-cols-2 xl:gap-y-2 xl:grid-rows-[auto_1fr] xl:grid-cols-[repeat(var(--tactics),minmax(124px,260px))] xl:overflow-x-auto xl:-m-1 xl:p-1"
             style={{ "--tactics": tactics.length } as React.CSSProperties}>
          {tactics.map((tactic) => {
            const own = cells.filter((c) => (c.tactic_uid ?? "") === tactic);
            return (
              <section key={tactic} className="min-w-0 flex flex-col gap-2 xl:grid xl:row-span-2 xl:grid-rows-subgrid">
                <h3 className="text-[13px] font-semibold">
                  {TACTICS.get(tactic) ?? "Other tactic"}
                  <span className="block font-mono font-normal text-xxs text-muted">{tactic || "none given"}</span>
                </h3>
                <ul className="grid content-start grid-cols-2 xl:grid-cols-1 gap-2">
                  {own.map((cell) => (
                    <li key={`${cell.technique_uid} ${cell.attack_class}`}>
                      <Cell cell={cell} name={names.get(cell.technique_uid ?? "")} part={Math.sqrt(cell.n / most)} />
                    </li>
                  ))}
                </ul>
              </section>
            );
          })}
        </div>
        <p className="mt-6 text-xxs text-muted">
          Only what was seen. A technique that is not here was not seen, which does not mean that nobody tried it.
        </p>
      </Card>
    </State>
  );
}

function Cell({ cell, name, part }: { cell: MatrixCell; name?: string; part: number }) {
  const inside = (
    <>
      <span className="text-[13px] font-semibold leading-snug break-words">{titleOf(cell.attack_class)}</span>
      <span className="text-xxs leading-snug break-words">
        <span className="font-mono">{cell.technique_uid}</span> {name}
      </span>
      <span className="mt-auto pt-2 flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="text-[20px] font-bold leading-none tabular-nums" title={`${count(cell.n)} events`}>{compact(cell.n)}</span>
        {cell.alerts > 0 && <span className="text-xxs tabular-nums">{compact(cell.alerts)} {cell.alerts === 1 ? "alert" : "alerts"}</span>}
        {cell.high > 0 && <span className="pill py-0.5 bg-surface text-danger tabular-nums">{compact(cell.high)} high</span>}
      </span>
    </>
  );
  const look = { style: { background: fill(part) }, className: "flex flex-col gap-1 h-full min-h-[124px] rounded-xl p-3" };
  if (!cell.attack_class) return <div {...look}>{inside}</div>;
  return (
    <a {...look} href={linkTo("events", { tab: "all", attack_class: cell.attack_class })}
       className={`${look.className} hover:ring-2 hover:ring-link`}>
      {inside}
    </a>
  );
}
