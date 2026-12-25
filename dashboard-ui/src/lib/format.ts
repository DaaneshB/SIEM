/** Formatting that several views share, so they cannot drift apart. */

export const SEVERITY: Record<number, { label: string; tone: string }> = {
  1: { label: "Informational", tone: "faint" },
  2: { label: "Low", tone: "faint" },
  3: { label: "Medium", tone: "accent" },
  4: { label: "High", tone: "warn" },
  5: { label: "Critical", tone: "critical" },
  6: { label: "Fatal", tone: "critical" },
};

const toneClass: Record<string, string> = {
  faint: "bg-faint/10 text-faint",
  warn: "bg-warn/10 text-warn",
  critical: "bg-critical/15 text-critical",
  accent: "bg-accent/15 text-link",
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

/** In full while there is room for it, which is up to five digits. */
export function count(n: number): string {
  return Math.abs(n) < 100_000 ? n.toLocaleString() : compact(n);
}

export const PORT_NAMES: Record<number, string> = {
  22: "SSH", 23: "Telnet", 80: "HTTP", 443: "HTTPS", 445: "SMB", 2323: "Telnet", 3389: "RDP",
};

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

/** The time alone for today, with the day for anything older. */
export function whenOf(ms: number | null | undefined, seconds = false): string {
  if (!ms && ms !== 0) return "--";
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "invalid";
  const now = new Date();
  const today = date.toDateString() === now.toDateString();
  return date.toLocaleString([], {
    ...(date.getFullYear() !== now.getFullYear() && { year: "numeric" }),
    ...(!today && { month: "short", day: "numeric" }),
    hour: "2-digit", minute: "2-digit", ...(seconds && { second: "2-digit" }), hour12: false,
  });
}

export function sinceOf(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "never";
  if (seconds < 90) return `${Math.round(seconds)}s ago`;
  if (seconds < 5400) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86400)}d ago`;
}

/** Words of an attack class that are not just capitalised. */
const WORDS = new Map([["sqli", "SQL Injection"], ["sql", "SQL"], ["xss", "XSS"], ["ssh", "SSH"], ["cmd", "Command"]]);

export function titleOf(value: string | null | undefined): string {
  if (!value) return "--";
  return value.split("_")
    .map((word) => WORDS.get(word) ?? word.charAt(0).toUpperCase() + word.slice(1)).join(" ");
}
