import { ReactNode } from "react";
import { clsx } from "clsx";
import { X } from "lucide-react";
import { EventRow } from "@/lib/api";
import { SEVERITY, count, severityTone } from "@/lib/format";
import { useCountUp } from "@/lib/motion";
import { useRoute } from "@/lib/route";

export function Card({ title, action, children, className, hero }: {
  title?: string; hero?: boolean; action?: ReactNode; children: ReactNode; className?: string;
}) {
  return (
    <section className={clsx(hero ? "card-hero" : "card", "flex flex-col min-w-0", className)}>
      {title && (
        <header className="card-head">
          <h2 className="card-title">{title}</h2>
          {action}
        </header>
      )}
      <div className="p-5 min-w-0 flex-1">{children}</div>
    </section>
  );
}

/**
 * A headline aggregate.
 *
 * Deliberately much heavier and larger than anything in the tables below.
 * These numbers and the alert rows were close enough in weight that the
 * page read as one flat list, so the summary did not function as a summary
 * -- the eye had nothing to land on first. Accent colour by default,
 * overridable per tone so "alerts" can be the colour of alerts everywhere.
 */
export function Stat({ label, value, tone = "accent" }: {
  label: string; value: ReactNode; tone?: string;
}) {
  return (
    <div className="card px-5 py-4 flex flex-col justify-center gap-2 min-h-[104px]">
      <span className="text-[14px] text-muted">{label}</span>
      <span className={clsx("stat", statTone[tone] ?? statTone.accent)}>{value}</span>
    </div>
  );
}

/**
 * Empty, loading and error are three different things and must not look the
 * same. "No events" and "the query failed" lead to opposite next actions,
 * and a spinner that never resolves reads as "no events" if they share a
 * component. An empty view names the time range, because a longer one may not
 * be empty; `emptyText` is for the few that do not depend on it.
 */
export function State({ loading, error, empty, emptyText, children }: {
  loading?: boolean; error?: string | null; empty?: boolean; emptyText?: string;
  children: ReactNode;
}) {
  const { range } = useRoute();
  if (error) {
    return (
      <div className="flex flex-col items-center justify-center py-10 gap-1 text-center">
        <p className="text-[13px] text-danger">Could not load this</p>
        <p className="text-xxs text-faint max-w-sm">{error}</p>
      </div>
    );
  }
  if (loading) {
    return (
      <div className="flex items-center justify-center py-10">
        <span className="text-[13px] text-faint">Loading…</span>
      </div>
    );
  }
  if (empty) {
    return (
      <div className="flex items-center justify-center py-10">
        <span className="text-[13px] text-faint">{emptyText ?? `Nothing ${range.phrase}`}</span>
      </div>
    );
  }
  return <>{children}</>;
}

/** A number that counts up to its value. A screen reader gets the value. */
export function Count({ n }: { n: number }) {
  const shown = useCountUp(n);
  return <><span aria-hidden>{count(shown)}</span><span className="sr-only">{count(n)}</span></>;
}

/** How serious an event is, and whether the IPS blocked its sender for it. */
export function Severity({ row }: { row: Pick<EventRow, "severity_id" | "blocked"> }) {
  return (
    <span className="inline-flex gap-1">
      <Pill tone={severityTone(row.severity_id)}>{SEVERITY[row.severity_id]?.label ?? "Unknown"}</Pill>
      {row.blocked && <Pill tone="bg-ok/15 text-ok">Blocked</Pill>}
    </span>
  );
}

export function Pill({ tone, children }: { tone: string; children: ReactNode }) {
  return <span className={clsx("pill", tone)}>{children}</span>;
}

/** Headline colours. Written in full so Tailwind can see them. */
const statTone: Record<string, string> = {
  accent: "text-link",
  scan: "text-scan",
  danger: "text-danger",
  warn: "text-warn",
  ok: "text-ok",
  ink: "text-ink",
};

/**
 * A labelled proportional bar.
 *
 * Instead of a list of pills: a bar uses the width the card already has and
 * makes the proportions readable without a second glance at the numbers.
 */
export function BarRow({ label, value, high = 0, max, suffix, tone = "bg-danger", href }: {
  label: ReactNode; value: number; max: number; suffix?: ReactNode; tone?: string;
  /** How much of `value` is High alerts, which is that much in red. */
  high?: number;
  /** What a click on any part of the row opens. */
  href?: string;
}) {
  const pct = max > 0 && value > 0 ? Math.max(2, Math.round((value / max) * 100)) : 0;
  const row = (
    <>
      <span className="flex items-baseline justify-between gap-3">
        <span className={clsx("text-[13px] truncate max-md:py-2", href && "group-hover:underline")}>{label}</span>
        <span className="text-[13px] font-medium tabular-nums shrink-0">{suffix ?? value}</span>
      </span>
      <span className="block h-2 rounded-full bg-raised overflow-hidden">
        <span className={clsx("flex h-full rounded-full overflow-hidden", tone)} style={{ width: `${pct}%` }}>
          {high > 0 && <span className="bg-danger min-w-[3px]" style={{ width: `${(100 * high) / value}%` }} />}
        </span>
      </span>
    </>
  );
  const look = "flex flex-col gap-1.5 rounded-lg";
  return href ? <a href={href} className={clsx("group", look)}>{row}</a> : <div className={look}>{row}</div>;
}

/** Above data that is still shown although the last refresh failed. */
export function Outdated({ error }: { error?: string | null }) {
  if (!error) return null;
  return <p role="status" className="mb-4 text-[13px] text-danger">Could not refresh, so this is old: {error}</p>;
}

export function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto -mx-5 -mb-5">
      <table className="w-full border-collapse">
        <thead>
          <tr>{head.map((h) => <th key={h} className="th-cell">{h}</th>)}</tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

/** A filter that a link set, to take off again. */
export function Chip({ name, onRemove, children }: { name: string; onRemove: () => void; children: ReactNode }) {
  return (
    <span className="inline-flex items-center rounded-xl bg-accent/20 pl-3 text-[13px] tabular-nums">
      {children}
      <button type="button" onClick={onRemove} aria-label={`Remove the filter: ${name}`}
              className="grid place-items-center w-11 h-11 md:w-9 md:h-9 rounded-xl hover:text-link">
        <X size={14} />
      </button>
    </span>
  );
}
