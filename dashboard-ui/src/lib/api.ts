/**
 * Every call the UI makes to Flask, in one file.
 *
 * Same-origin throughout: Vite proxies /api to Flask in development, and in
 * production Flask serves the built bundle, so there is no base URL to
 * configure and no CORS to arrange.
 */

export interface Stats {
  total_events: number;
  total_alerts: number;
  /** Every alert is in one of these. `high` is High and Critical; `scans` is
   * port and web scans below that. */
  alert_counts: { high: number; scans: number; other: number };
  /** Distinct source addresses. `top_sources` is only the first ten. */
  unique_sources: number;
  first_event_ms: number | null;
  last_event_ms: number | null;
  by_source: Record<string, number>;
  by_attack_class: Record<string, number>;
  by_technique: Record<string, number>;
  by_severity: Record<string, number>;
  by_class: Record<string, number>;
  top_sources: { src_ip: string; events: number; alerts: number }[];
  top_paths?: { path: string; requests: number; alerts: number }[];
  top_ports: { port: number; events: number; alerts: number }[];
  bucket_seconds?: number;
  timeline?: { bucket_ms: number; total: number; alerts: number }[];
}

type AlertCounts = Stats["alert_counts"];

export interface SourceRow {
  src_ip: string;
  events: number;
  alerts: number;
  high: number;
  /** Addresses there are in all. The list is only the first ten. */
  total: number;
  /** Its first event in the time range. */
  first_ms: number;
}

/** A match of the address search, over everything stored. */
export interface AddressMatch {
  src_ip: string;
  events: number;
  alerts: number;
  last_ms: number;
}

export interface OverviewData {
  /** Where the time range began. */
  since_ms: number;
  counts: AlertCounts & { events: number };
  /** The period before, equally long. Null if it is not in the store. */
  previous: AlertCounts | null;
  ips: {
    detected: number;
    /** Only blocks the IPS log confirms. */
    blocked: number;
    addresses_blocked: number;
    failed: number;
  };
  bucket_seconds: number;
  /** Every bucket of the range, empty ones too. */
  timeline: (AlertCounts & { bucket_ms: number; ips_detected: number; ips_blocked: number })[];
  top_sources: SourceRow[];
  /** Null if the store holds nothing older than the range. */
  new_sources: SourceRow[] | null;
}

export interface GeoTotals {
  available: boolean;
  status: string;
  /** The most alerts first. */
  countries: Place[];
  /** Addresses that have no country, by kind. */
  scopes: Place[];
}

export interface Place {
  /** Of the country, in two letters, or of the kind of address. */
  code: string;
  name: string;
  events: number;
  alerts: number;
  high: number;
}

/** One sensor over time. */
export interface ActivityData {
  /** Where the time range began. */
  since_ms: number;
  bucket_seconds: number;
  /** Every bucket of the range, empty ones too. */
  timeline: (AlertCounts & { bucket_ms: number; events: number })[];
}

export interface EventRow {
  uid: string;
  time_ms: number;
  source: string;
  src_ip: string | null;
  dst_port: number | null;
  attack_class: string | null;
  technique_uid: string | null;
  severity_id: number;
  class_name: string;
  class_uid: number;
  is_alert: boolean;
  action?: string;
  disposition?: string;
  /** An IPS alert whose BLOCK line followed. Not on streamed rows, which are
   * sent before there can be one. */
  blocked?: boolean;
  rule_name?: string | null;
  http_method?: string | null;
  http_path?: string | null;
  http_status?: number | null;
  message?: string;
}

/** One address that caused an alert. */
export interface AttackerRow {
  src_ip: string;
  place: string;
  sources: string[];
  events: number;
  alerts: number;
  high: number;
  last_ms: number;
  /** Over everything stored, and only a block the IPS log confirms. */
  last_block_ms: number | null;
  /** Equal parts of the time range, the oldest first. */
  activity: { alerts: number; high: number }[];
}

export type AttackerSort = "sensors" | "high" | "last";

export interface AttackerList {
  /** All there are. `attackers` is only the first hundred. */
  total: number;
  /** Seen by more than one sensor. */
  several: number;
  /** The name of the country asked for, if any address is from there. */
  country: string | null;
  attackers: AttackerRow[];
}

export interface SensorHealth {
  sensor: string;
  status: "healthy" | "degraded" | "stale" | "unknown" | "down" | "unreachable" | "quiet";
  last_event_ms: number | null;
  last_ops_ms: number | null;
  silent_seconds: number | null;
  events: number;
  alerts: number;
  errors: number;
  block_failures: number;
  packet_drops?: number;
  /** What the last check, or the loss, said. */
  detail?: string | null;
  restarts: number;
}

export interface MatrixCell {
  tactic_uid: string | null;
  technique_uid: string | null;
  attack_class: string | null;
  n: number;
  alerts: number;
  high: number;
  max_sev: number;
}

export interface MatrixData {
  observed: MatrixCell[];
  taxonomy: { technique_uid: string; technique_name: string }[];
}

/** One address, over the time range asked for. */
export interface SourceProfile {
  src_ip: string;
  /** Where the time range began. */
  since_ms: number;
  /** Country, or what kind of address it is when it has none. */
  place: string;
  /** Over everything stored, not only the time range. */
  first_ms: number | null;
  last_ms: number | null;
  ips: {
    events: number;
    last_block_ms: number | null;
    /** The IPS wanted to block, which may have failed. */
    last_decision_ms: number | null;
  };
  stats: Stats;
  bucket_seconds: number;
  sensors: SensorActivity[];
}

interface Activity {
  events: number;
  alerts: number;
  high: number;
  scans: number;
  blocked: number;
}

export interface SensorActivity extends Activity {
  sensor: string;
  timeline: (Activity & { bucket_ms: number })[];
}

/** An event in words. Every value is text an attacker may have written. */
export interface EventSummary {
  headline: string;
  /** An IPS alert whose BLOCK line followed. */
  blocked: boolean;
  facts: { label: string; value: string; address?: string; time_ms?: number }[];
}

export interface EventRecord {
  summary: EventSummary;
  event: {
    time: number;
    severity_id: number;
    metadata: { log_provider?: string };
    [field: string]: unknown;
  };
}

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

async function request(path: string, params?: Record<string, string | number | undefined>): Promise<Response> {
  const url = new URL(path, window.location.origin);
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value !== undefined && value !== "") url.searchParams.set(key, String(value));
  }
  const response = await fetch(url.toString(), { headers: { Accept: "application/json" } });
  if (!response.ok) {
    // The API returns {"error": "..."} with a 400 for a value it will not
    // guess at. Surfacing that text beats "request failed".
    let detail = `${response.status} ${response.statusText}`;
    try {
      const body = await response.json();
      if (body?.error) detail = body.error;
    } catch {
      /* a non-JSON error body is not worth a second failure */
    }
    throw new ApiError(detail, response.status);
  }
  return response;
}

async function get<T>(...args: Parameters<typeof request>): Promise<T> {
  return (await request(...args)).json() as Promise<T>;
}

export type Filters = {
  source?: string;
  attack_class?: string;
  min_severity?: number;
  alerts_only?: 1;
  /** Minutes back from now. */
  window?: number;
  src_ip?: string;
  dst_port?: number;
  /** Only the lines in the IPS log that say a block took effect. */
  blocks_only?: 1;
  /** An exact period, both ends included. `window` does not count then. */
  since_ms?: number;
  until_ms?: number;
  /** Some of high, other and scans, with commas: alerts of these kinds. */
  kinds?: string;
};

export const api = {
  stats: (f: Filters = {}) => get<Stats>("/api/stats", f),
  overview: (window?: number) => get<OverviewData>("/api/overview", { window }),
  events: (f: Filters & { limit?: number; offset?: number } = {}) =>
    get<EventRow[]>("/api/events", { limit: 100, ...f }),
  /** A page of a list that stands still: give `upTo` of the first page to the
   * next ones. */
  eventPage: async (f: Filters, limit: number, offset: number, upTo?: string) => {
    const response = await request("/api/events", { ...f, limit, offset, up_to_row: upTo });
    return {
      rows: await response.json() as EventRow[],
      upTo: response.headers.get("X-Newest-Row") ?? undefined, at: Date.now(),
    };
  },
  event: (uid: string) => get<EventRecord>(`/api/event/${encodeURIComponent(uid)}`, { summary: 1 }),
  addresses: (q: string) => get<AddressMatch[]>("/api/addresses", { q }),
  source: (src_ip: string, window?: number) =>
    get<SourceProfile>("/api/source", { src_ip, window }),
  geo: (f: Filters = {}) => get<GeoTotals>("/api/geo", f),
  attackers: (sort: AttackerSort, window?: number, country?: string) =>
    get<AttackerList>("/api/attackers", { sort, window, country }),
  activity: (source: string, window?: number) =>
    get<ActivityData>("/api/activity", { source, window }),
  attackMatrix: (f: Filters = {}) => get<MatrixData>("/api/attack-matrix", f),
  /** `window` limits the counts. Status and times are always the latest. */
  health: (window?: number) =>
    get<{ sensors: SensorHealth[]; recent_errors: unknown[] }>("/api/health", { window }),
  ops: (f: { limit?: number } = {}) => get<unknown[]>("/api/ops", f),
  filters: () => get<Record<string, string[]>>("/api/filters"),
};

/** Server-sent events, with the reconnect the dashboard needs overnight. */
export function subscribe({ onEvent, onMissed, onOpen, onLost }: {
  onEvent: (row: EventRow) => void;
  /** Events were stored that the stream did not bring: before it opened, or
   * too many at once. */
  onMissed: () => void;
  onOpen: () => void;
  onLost: () => void;
}): () => void {
  let source: EventSource | null = null;
  let stopped = false;
  let timer: ReturnType<typeof setTimeout>;
  let retry = 1000;

  const connect = () => {
    source = new EventSource("/api/stream");
    let dropped = 0;
    source.onopen = () => { onOpen(); onMissed(); };
    source.onmessage = (message) => {
      retry = 1000;
      try {
        onEvent(JSON.parse(message.data) as EventRow);
      } catch {
        /* a malformed frame must not kill the stream */
      }
    };
    source.addEventListener("lag", (message) => {
      const { dropped: now } = JSON.parse((message as MessageEvent).data);
      if (now > dropped) onMissed();
      dropped = now;
    });
    source.onerror = () => {
      source?.close();
      if (stopped) return;
      onLost();
      // Backoff, capped. A dashboard left open overnight against a
      // restarted collector should reconnect, not hammer it.
      timer = setTimeout(connect, retry);
      retry = Math.min(retry * 2, 30000);
    };
  };

  connect();
  return () => {
    stopped = true;
    clearTimeout(timer);
    source?.close();
  };
}
