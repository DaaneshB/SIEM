import { SensorHealth } from "@/lib/api";
import { sinceOf } from "@/lib/format";

/**
 * One colour per sensor, defined once.
 *
 * Four views show a sensor name and all four used the same grey pill, so
 * telling at a glance whether a spike came from the IPS or the honeypot
 * meant reading every row. Colour carries that distinction without costing
 * any space.
 *
 * Defined here rather than inline in each view for the obvious reason: three
 * copies of a colour decision drift, and a sensor that is blue on one screen
 * and amber on the next is worse than no colour at all.
 *
 * The classes are written out in full, never assembled from a template
 * literal -- Tailwind generates classes by scanning source text, so
 * `bg-${hue}/10` would never exist in the stylesheet.
 */

export interface SensorStyle {
  /** Pill: tinted background plus matching text. */
  pill: string;
  label: string;
}

const STYLES: Record<string, SensorStyle> = {
  ips: {
    pill: "bg-info/15 text-info",
    label: "IPS",
  },
  labctl: {
    pill: "bg-accent/15 text-link",
    label: "labctl",
  },
  socd: {
    pill: "bg-warn/15 text-warn",
    label: "socd",
  },
  honeypot: {
    pill: "bg-ok/15 text-ok",
    label: "honeypot",
  },
  // Not a sensor: what the threshold rules concluded from the others.
  correlation: {
    pill: "bg-faint/10 text-faint",
    label: "threshold rules",
  },
};

const UNKNOWN: SensorStyle = {
  pill: "bg-faint/10 text-faint",
  label: "unknown",
};

/** Style for a sensor name, falling back to a neutral grey.
 *
 * An unrecognised sensor deliberately gets grey rather than a colour picked
 * by hashing the name: a stable palette where grey means "not one of ours"
 * is more informative than four more arbitrary hues nobody can decode.
 */
export function sensorStyle(name: string | null | undefined): SensorStyle {
  if (!name) return UNKNOWN;
  return STYLES[name.toLowerCase()] ?? UNKNOWN;
}

export function sensorLabel(name: string | null | undefined): string {
  if (!name) return "unknown";
  return STYLES[name.toLowerCase()]?.label ?? name;
}

/** Every known sensor, for legends. */
export const KNOWN_SENSORS = Object.keys(STYLES);

/** What a sensor said about itself, which starts in lower case. */
function sentence(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** What is wrong with a sensor, to follow its name. Null if nothing is. */
export function problemOf(s: SensorHealth): string | null {
  const heard = `Last heard from ${sinceOf(s.silent_seconds)}.`;
  switch (s.status) {
    case "healthy": return null;
    case "down": return `is down. ${s.detail ?? heard}`;
    case "degraded": return `has a problem. ${s.detail ? sentence(s.detail) : heard}`;
    // The collector knows why. For the others the detail is their last check,
    // which may well have been good.
    case "unreachable":
      return `cannot be reached. ${(s.sensor === "collector" && s.detail) || heard}`;
    // One that is checked is stale when the checks stop, even if it still talks.
    case "stale":
      return s.detail && s.sensor !== "collector" ? "has not been checked lately." : `is silent. ${heard}`;
    case "quiet": return "works, but has had no traffic for 12 hours.";
    default: return "has never reported.";
  }
}

/** Worth a look, but it works. */
export function isMild(s: SensorHealth): boolean {
  return s.status === "degraded" || s.status === "quiet";
}
