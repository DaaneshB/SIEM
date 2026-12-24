import { ReactNode } from "react";
import { clsx } from "clsx";
import { toneClass } from "@/lib/format";
import { useRoute } from "@/lib/route";

export function Card({ title, action, children, className }: {
  title?: string; action?: ReactNode; children: ReactNode; className?: string;
}) {
  return (
    <section className={clsx("card flex flex-col min-w-0", className)}>
      {title && (
        <header className="card-head">
          <h2 className="card-title">{title}</h2>
          {action}
        </header>
      )}
      <div className="p-4 min-w-0 flex-1">{children}</div>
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
export function Stat({ label, value, delta, tone = "accent" }: {
  label: string; value: ReactNode; delta?: string; tone?: string;
}) {
  return (
    <div className="card px-5 py-4 flex flex-col justify-center gap-1.5 min-h-[104px]">
      <span className="label">{label}</span>
      <div className="flex items-end gap-2">
        <span className={clsx("stat", statTone[tone] ?? statTone.accent)}>{value}</span>
        {delta && (
          // toneClass, not a template literal: Tailwind generates classes by
          // scanning source text, so `bg-${tone}/10` would never exist in the
          // stylesheet and the pill would render unstyled.
          <span className={clsx("pill mb-0.5", toneClass[tone] ?? toneClass.accent)}>
            {delta}
          </span>
        )}
      </div>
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

export function Pill({ tone, children }: { tone: string; children: ReactNode }) {
  return <span className={clsx("pill", tone)}>{children}</span>;
}

/** Headline colours. Written in full so Tailwind can see them. */
const statTone: Record<string, string> = {
  accent: "text-accent",
  danger: "text-danger",
  warn: "text-warn",
  ok: "text-ok",
  ink: "text-ink",
};

/**
 * A labelled proportional bar.
 *
 * Replaces lists of small pills in cards sized for charts -- the severity
 * breakdown in particular was five short pills adrift in a tall box. A bar
 * uses the width the card already has and makes the proportions readable
 * without a second glance at the numbers.
 */
export function BarRow({ label, value, max, tone = "accent", suffix }: {
  label: ReactNode; value: number; max: number; tone?: string; suffix?: ReactNode;
}) {
  const pct = max > 0 ? Math.max(2, Math.round((value / max) * 100)) : 0;
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-[13px] truncate">{label}</span>
        <span className="text-[13px] font-medium tabular-nums shrink-0">{suffix ?? value}</span>
      </div>
      <div className="h-2 rounded-full bg-raised overflow-hidden">
        <div className={clsx("h-full rounded-full", barTone[tone] ?? barTone.accent)}
             style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

const barTone: Record<string, string> = {
  accent: "bg-accent",
  danger: "bg-danger",
  warn: "bg-warn",
  ok: "bg-ok",
  critical: "bg-critical",
  faint: "bg-faint",
};

export function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto -mx-4 -mb-4">
      <table className="w-full border-collapse">
        <thead>
          <tr>{head.map((h) => <th key={h} className="th-cell">{h}</th>)}</tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}
