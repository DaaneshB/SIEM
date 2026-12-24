/** Formatting that several views share, so they cannot drift apart. */

export const SEVERITY: Record<number, { label: string; tone: string }> = {
  1: { label: "Informational", tone: "faint" },
  2: { label: "Low", tone: "ok" },
  3: { label: "Medium", tone: "warn" },
  4: { label: "High", tone: "danger" },
  5: { label: "Critical", tone: "critical" },
  6: { label: "Fatal", tone: "critical" },
};

export const toneClass: Record<string, string> = {
  faint: "bg-faint/10 text-faint",
  ok: "bg-ok/10 text-ok",
  warn: "bg-warn/10 text-warn",
  danger: "bg-danger/10 text-danger",
  critical: "bg-critical/15 text-critical",
  accent: "bg-accent/10 text-accent",
};

export function severityTone(id: number): string {
  return toneClass[SEVERITY[id]?.tone ?? "faint"];
}

export function compact(n: number): string {
  if (!Number.isFinite(n)) return "0";
  if (Math.abs(n) >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (Math.abs(n) >= 10_000) return `${Math.round(n / 1000)}k`;
  if (Math.abs(n) >= 1_000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

/**
 * A timestamp the reader can act on.
 *
 * Guarded because an out-of-range time throws RangeError from toISOString,
 * and this runs inside a list render -- one bad row would blank the whole
 * feed rather than showing one odd cell.
 */
export function timeOf(ms: number | null | undefined): string {
  if (!ms && ms !== 0) return "--";
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "invalid";
  return date.toLocaleTimeString([], { hour12: false });
}

export function dateTimeOf(ms: number | null | undefined): string {
  if (!ms && ms !== 0) return "--";
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "invalid";
  return date.toLocaleString([], { hour12: false });
}

export function sinceOf(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "never";
  if (seconds < 90) return `${Math.round(seconds)}s ago`;
  if (seconds < 5400) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86400)}d ago`;
}

export function titleOf(value: string | null | undefined): string {
  if (!value) return "--";
  return value.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
