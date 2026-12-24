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
  /** Solid fill for chart series and bars. */
  fill: string;
  /** Left border accent for cards and rows. */
  edge: string;
  label: string;
}

const STYLES: Record<string, SensorStyle> = {
  ips: {
    pill: "bg-danger/15 text-danger",
    fill: "rgb(var(--danger))",
    edge: "border-l-danger",
    label: "IPS",
  },
  labctl: {
    pill: "bg-accent/15 text-accent",
    fill: "rgb(var(--accent))",
    edge: "border-l-accent",
    label: "labctl",
  },
  socd: {
    pill: "bg-warn/15 text-warn",
    fill: "rgb(var(--warn))",
    edge: "border-l-warn",
    label: "socd",
  },
  honeypot: {
    pill: "bg-ok/15 text-ok",
    fill: "rgb(var(--ok))",
    edge: "border-l-ok",
    label: "honeypot",
  },
  // Not a sensor: what the threshold rules concluded from the others.
  correlation: {
    pill: "bg-faint/10 text-faint",
    fill: "rgb(var(--faint))",
    edge: "border-l-line",
    label: "threshold rules",
  },
};

const UNKNOWN: SensorStyle = {
  pill: "bg-faint/10 text-faint",
  fill: "rgb(var(--faint))",
  edge: "border-l-line",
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
