/**
 * Sample-data fetch shim, used only by the preview build (VITE_MOCK=1).
 *
 * This exists so the UI can be looked at before the collector has any data
 * in it, and so a layout regression is caught here rather than in front of
 * the live stack. Every address below is RFC 5737 documentation space or a
 * reserved range -- nothing real, nothing routable.
 */
const NOW = Date.now();
const SOURCES = ["honeypot", "ips", "labctl"];
const CLASSES = [
  "brute_force", "sql_injection", "path_traversal", "scanner",
  "network_discovery", "credential_access", "exploit_public_app", "xss",
];
const IPS = [
  "192.0.2.14", "192.0.2.77", "198.51.100.23", "198.51.100.91",
  "203.0.113.5", "203.0.113.188", "192.0.2.201", "198.51.100.4",
];
const PATHS = ["/", "/admin", "/../../etc/passwd", "/login", "/wp-login.php"];
const PORTS = [22, 23, 80, 443, 445, 3389];

function rows(n: number) {
  return Array.from({ length: n }, (_, i) => {
    const severity = 1 + ((i * 7) % 5);
    const web = [80, 443].includes(PORTS[i % PORTS.length]);
    return {
      uid: `sample-${i}`,
      time_ms: NOW - i * 45_000,
      source: SOURCES[i % SOURCES.length],
      src_ip: IPS[i % IPS.length],
      dst_port: PORTS[i % PORTS.length],
      attack_class: CLASSES[i % CLASSES.length],
      technique_uid: ["T1110", "T1190", "T1046", "T1595"][i % 4],
      severity_id: severity,
      class_name: i % 3 === 0 ? "Detection Finding" : "HTTP Activity",
      class_uid: i % 3 === 0 ? 2004 : 4002,
      is_alert: severity >= 3,
      action: "Observed",
      disposition: "Unknown",
      blocked: SOURCES[i % SOURCES.length] === "ips" && severity === 5,
      rule_name: severity >= 3 ? `${CLASSES[i % CLASSES.length]} attempt detected` : null,
      http_method: !web ? null : i % 2 ? "GET" : "POST",
      http_path: !web ? null : PATHS[i % PATHS.length],
      http_status: !web ? null : [200, 404, 403, 500][i % 4],
    };
  });
}

const EVENTS = rows(240);

const STATS = {
  total_events: 48_213,
  total_alerts: 3_104,
  alert_counts: { high: 612, scans: 1_842, other: 650 },
  unique_sources: 1_274,
  first_event_ms: NOW - 86_400_000,
  last_event_ms: NOW - 12_000,
  by_source: { honeypot: 31_002, ips: 11_890, labctl: 5_321 },
  by_attack_class: Object.fromEntries(
    CLASSES.map((c, i) => [c, 4200 - i * 430]),
  ),
  by_technique: { T1110: 9120, T1190: 4310, T1046: 2890, T1595: 1740 },
  by_severity: { "1": 21_004, "2": 14_105, "3": 8_900, "4": 3_200, "5": 1_004 },
  by_class: { "4002": 40_110, "2004": 8_103 },
  top_sources: IPS.map((ip, i) => ({
    src_ip: ip, events: 5_200 - i * 540, alerts: 410 - i * 44,
  })),
  top_paths: PATHS.map((path, i) => ({
    path, requests: 6_100 - i * 1_050, alerts: i * 210,
  })),
  top_ports: PORTS.map((port, i) => ({
    port, events: 9_167 - i * 1_600, alerts: 700 - i * 90,
  })),
  bucket_seconds: 300,
  timeline: Array.from({ length: 48 }, (_, i) => ({
    bucket_ms: NOW - (47 - i) * 300_000,
    total: 420 + Math.round(260 * Math.sin(i / 3.1)) + (i % 5) * 31,
    alerts: 40 + Math.round(26 * Math.sin(i / 2.3)) + (i % 3) * 7,
  })),
};

const OVERVIEW = (() => {
  const step = 900_000;
  const timeline = Array.from({ length: 96 }, (_, i) => ({
    bucket_ms: Math.floor(NOW / step) * step - (95 - i) * step,
    high: Math.max(0, Math.round(5 + 6 * Math.sin(i / 9) + (i % 7 === 0 ? 9 : 0))),
    other: 5 + ((i * 5) % 7),
    scans: Math.round(17 + 9 * Math.sin(i / 14 + 2)) + ((i * 3) % 5),
    ips_detected: Math.max(0, Math.round(6 + 5 * Math.sin(i / 9)) + (i % 4)),
    ips_blocked: i % 9 === 0 ? 2 : i % 13 === 0 ? 1 : 0,
  }));
  const sum = (key: "high" | "other" | "scans" | "ips_detected" | "ips_blocked") =>
    timeline.reduce((n, b) => n + b[key], 0);
  const source = (ip: string, i: number) => ({
    src_ip: ip, events: 5_200 - i * 540, alerts: 410 - i * 44, high: 92 - i * 11,
    total: IPS.length, first_ms: NOW - (i + 1) * 5_400_000,
  });
  return {
    since_ms: timeline[0].bucket_ms,
    counts: { events: 48_213, high: sum("high"), other: sum("other"), scans: sum("scans") },
    previous: { high: 498, other: 802, scans: 1_610 },
    ips: {
      detected: sum("ips_detected"), blocked: sum("ips_blocked"), addresses_blocked: 17, failed: 2,
    },
    bucket_seconds: step / 1000,
    timeline,
    top_sources: IPS.map(source),
    new_sources: [...IPS].reverse().slice(0, 5).map((ip, i) => ({
      ...source(ip, i), events: 140 - i * 22, alerts: 31 - i * 6, high: 9 - i * 2, total: 5,
    })),
  };
})();

const GEO = {
  available: true,
  status: "GeoLite2-Country (sample)",
  countries: [
    { code: "CN", name: "China", events: 9120, alerts: 1210, high: 134 },
    { code: "RU", name: "Russia", events: 6840, alerts: 980, high: 108 },
    { code: "US", name: "United States", events: 4310, alerts: 402, high: 44 },
    { code: "BR", name: "Brazil", events: 2890, alerts: 221, high: 24 },
    { code: "IN", name: "India", events: 2140, alerts: 190, high: 21 },
    { code: "NL", name: "Netherlands", events: 1740, alerts: 142, high: 15 },
    { code: "DE", name: "Germany", events: 1180, alerts: 98, high: 10 },
    { code: "VN", name: "Vietnam", events: 960, alerts: 121, high: 13 },
    { code: "ID", name: "Indonesia", events: 740, alerts: 88, high: 0 },
    { code: "GB", name: "United Kingdom", events: 520, alerts: 31, high: 0 },
    { code: "FR", name: "France", events: 410, alerts: 24, high: 0 },
    { code: "SG", name: "Singapore", events: 300, alerts: 19, high: 0 },
  ],
  scopes: [
    { code: "documentation", name: "Documentation (RFC 5737)", events: 13_513, alerts: 310, high: 12 },
    { code: "loopback", name: "Loopback", events: 2_210, alerts: 0, high: 0 },
    { code: "private", name: "Private use", events: 1_340, alerts: 0, high: 0 },
  ],
};

GEO.countries.sort((a, b) => b.alerts - a.alerts);

const TECHNIQUES: [string, string, string, string, number, number, number][] = [
  ["TA0043", "T1595.002", "Active Scanning: Vulnerability Scanning", "scanner", 1740, 1610, 0],
  ["TA0001", "T1190", "Exploit Public-Facing Application", "sqli", 3310, 902, 610],
  ["TA0001", "T1190", "Exploit Public-Facing Application", "exploit_public_app", 1140, 310, 310],
  ["TA0002", "T1059.004", "Command and Scripting Interpreter: Unix Shell", "shell_command", 410, 90, 22],
  ["TA0002", "T1059.007", "Command and Scripting Interpreter: JavaScript", "xss", 320, 74, 0],
  ["TA0003", "T1098.004", "Account Manipulation: SSH Authorized Keys", "ssh_key_persistence", 14, 14, 14],
  ["TA0006", "T1110", "Brute Force", "brute_force", 9120, 1210, 40],
  ["TA0006", "T1552.001", "Unsecured Credentials: Credentials In Files", "credential_access", 2210, 410, 120],
  ["TA0007", "T1046", "Network Service Discovery", "network_discovery", 2890, 2120, 0],
  ["TA0007", "T1083", "File and Directory Discovery", "path_traversal", 880, 240, 240],
  ["TA0011", "T1105", "Ingress Tool Transfer", "tool_transfer", 38, 38, 38],
  ["TA0040", "T1496", "Resource Hijacking", "cryptomining", 6, 6, 6],
];
const MATRIX = {
  observed: TECHNIQUES.map(([tactic_uid, technique_uid, , attack_class, n, alerts, high]) => ({
    tactic_uid, technique_uid, attack_class, n, alerts, high, max_sev: high ? 4 : 3 })),
  taxonomy: TECHNIQUES.map(([, technique_uid, technique_name]) => ({ technique_uid, technique_name })),
};

/** The honeypot over time. The sums are those of its /api/stats. */
const ACTIVITY = {
  since_ms: OVERVIEW.since_ms, bucket_seconds: OVERVIEW.bucket_seconds,
  timeline: OVERVIEW.timeline.map(({ bucket_ms, high, other, scans }, i) => {
    const part = { high: Math.floor(high / 2), other: Math.floor(other / 2), scans };
    return { bucket_ms, ...part,
             events: part.high + part.other + scans + Math.round(40 + 25 * Math.sin(i / 11)) + ((i * 7) % 9) };
  }),
};

const ATTACKERS = IPS.map((ip, i) => {
  const activity = Array.from({ length: 24 }, (_, bar) => {
    const alerts = Math.max(0, Math.round(9 * Math.sin((bar + i * 5) / (2 + (i % 3)))));
    return { alerts, high: alerts > 6 && i < 7 ? 2 : 0 };
  });
  return {
    src_ip: ip, sources: SOURCES.slice(0, Math.max(1, 3 - i)),
    place: ["China", "Russia", "United States", "Brazil", "Private use"][i % 5],
    events: 5_200 - i * 540, alerts: 410 - i * 44, high: Math.max(0, 92 - i * 14), activity,
    last_ms: NOW - ((i * 5) % 8) * 1_900_000 - 40_000,
    last_block_ms: i % 3 === 0 ? NOW - (i + 1) * 3_100_000 : null,
  };
});

const HEALTH = {
  sensors: [
    { sensor: "honeypot", status: "healthy", last_event_ms: NOW - 12_000, last_ops_ms: NOW - 30_000, silent_seconds: 12, events: 31_002, alerts: 2_104, errors: 0, block_failures: 0, packet_drops: 0, restarts: 1 },
    { sensor: "ips", status: "degraded", last_event_ms: NOW - 190_000, last_ops_ms: NOW - 60_000, silent_seconds: 190, events: 11_890, alerts: 890, errors: 3, block_failures: 2, packet_drops: 1_204, restarts: 4, detail: "dropped 1204 packet(s)" },
    { sensor: "labctl", status: "healthy", last_event_ms: NOW - 45_000, last_ops_ms: NOW - 45_000, silent_seconds: 45, events: 5_321, alerts: 110, errors: 0, block_failures: 0, packet_drops: 0, restarts: 0 },
    { sensor: "socd", status: "stale", last_event_ms: NOW - 9_600_000, last_ops_ms: NOW - 9_600_000, silent_seconds: 9_600, events: 402, alerts: 12, errors: 1, block_failures: 0, packet_drops: 0, restarts: 2 },
  ],
  recent_errors: [],
};

const FILTERS = { sources: SOURCES, attack_classes: CLASSES };

export function installMocks(): void {
  const real = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const path = new URL(url, window.location.origin);
    const json = (body: unknown) =>
      new Response(JSON.stringify(body), {
        status: 200, headers: { "Content-Type": "application/json" },
      });

    if (path.pathname === "/api/stats") {
      const source = path.searchParams.get("source");
      if (source === "honeypot") {
        const sum = (key: "events" | "high" | "other" | "scans") => ACTIVITY.timeline.reduce((n, b) => n + b[key], 0);
        const counts = { high: sum("high"), scans: sum("scans"), other: sum("other") };
        return json({
          ...STATS, top_ports: STATS.top_ports.map((p) => ({ ...p, events: Math.round(p.events / 5) })),
          by_attack_class: Object.fromEntries(CLASSES.map((c, i) => [c, 800 - i * 90])),
          top_sources: STATS.top_sources.map((s) => ({ ...s, events: Math.round(s.events / 4) })),
          top_paths: STATS.top_paths.map((p) => ({ ...p, requests: Math.round(p.requests / 5), alerts: Math.round(p.alerts / 5) })),
          total_events: sum("events"), unique_sources: 1_102, alert_counts: counts,
          total_alerts: counts.high + counts.scans + counts.other, by_source: { honeypot: sum("events") },
        });
      }
      return json(STATS);
    }
    if (path.pathname === "/api/overview") return json(OVERVIEW);
    if (path.pathname === "/api/geo") return json(GEO);
    if (path.pathname === "/api/addresses") {
      const q = path.searchParams.get("q") ?? "";
      return json(OVERVIEW.top_sources.filter((s) => s.src_ip.includes(q)).map((s, i) => ({
        src_ip: s.src_ip, events: s.events, alerts: s.alerts, last_ms: NOW - (i + 1) * 700_000,
      })));
    }
    if (path.pathname === "/api/events") {
      const limit = Number(path.searchParams.get("limit") ?? 100);
      const offset = Number(path.searchParams.get("offset") ?? 0);
      const source = path.searchParams.get("source");
      const minSeverity = Number(path.searchParams.get("min_severity") ?? 0);
      const attackClass = path.searchParams.get("attack_class");
      const srcIp = path.searchParams.get("src_ip");
      const minutes = Number(path.searchParams.get("window") ?? 0);
      let list = EVENTS;
      const port = path.searchParams.get("dst_port");
      const since = Number(path.searchParams.get("since_ms") ?? 0);
      const until = Number(path.searchParams.get("until_ms") ?? Infinity);
      list = list.filter((r) => r.time_ms >= since && r.time_ms <= until);
      if (port) list = list.filter((r) => r.dst_port === Number(port));
      if (path.searchParams.get("blocks_only") === "1") list = list.filter((r) => r.blocked);
      if (minutes) list = list.filter((r) => r.time_ms >= NOW - minutes * 60_000);
      if (path.searchParams.get("alerts_only") === "1") list = list.filter((r) => r.is_alert);
      if (source) list = list.filter((r) => r.source === source);
      if (minSeverity) list = list.filter((r) => r.severity_id >= minSeverity);
      if (attackClass) list = list.filter((r) => r.attack_class === attackClass);
      if (srcIp) list = list.filter((r) => r.src_ip?.includes(srcIp));
      return json(list.slice(offset, offset + limit));
    }
    if (path.pathname.startsWith("/api/event/")) {
      const uid = decodeURIComponent(path.pathname.slice("/api/event/".length));
      const row = EVENTS.find((r) => r.uid === uid) ?? EVENTS[0];
      return json({
        summary: {
          blocked: row.blocked,
          headline: row.http_path ? "Web request" : row.rule_name ?? row.class_name,
          facts: [
            { label: "Attack type", value: row.attack_class.replace(/_/g, " ") },
            { label: "From", value: "Documentation (TEST-NET-1)", address: row.src_ip },
            { label: "To", value: `port ${row.dst_port}` },
            { label: "Rule", value: row.rule_name ?? "None" },
            { label: "IPS", value: "Last blocked this address", time_ms: NOW - 600_000 },
          ],
        },
        event: { ...row, time: row.time_ms, metadata: { log_provider: row.source } },
      });
    }
    if (path.pathname === "/api/source") {
      const step = 1_800_000;
      const sensors = SOURCES.map((sensor, s) => {
        const timeline = Array.from({ length: 48 }, (_, i) => i)
          .filter((i) => (i * 7 + s * 5) % 11 < 4 + s)
          .map((i) => ({
            bucket_ms: NOW - (47 - i) * step, events: 3 + ((i * (s + 3)) % 17),
            alerts: i % 3, scans: i % 3 === 1 ? 1 : 0, high: i % 4 === 0 ? 1 : 0,
            blocked: sensor === "ips" && i % 6 === 0 ? 1 : 0,
          }));
        const sum = (key: "events" | "alerts" | "high" | "scans" | "blocked") =>
          timeline.reduce((n, b) => n + b[key], 0);
        return {
          sensor, timeline, events: sum("events"), alerts: sum("alerts"),
          high: sum("high"), scans: sum("scans"), blocked: sum("blocked"),
        };
      });
      return json({
        since_ms: 0, src_ip: path.searchParams.get("src_ip"), place: "Documentation (TEST-NET-1)",
        first_ms: NOW - 9 * 86_400_000, last_ms: NOW - 12_000,
        ips: { events: 410, last_block_ms: NOW - 600_000, last_decision_ms: NOW - 600_000 },
        stats: STATS, bucket_seconds: step / 1000, sensors,
      });
    }
    if (path.pathname === "/api/activity") return json(ACTIVITY);
    if (path.pathname === "/api/attack-matrix") return json(MATRIX);
    if (path.pathname === "/api/attackers") {
      const sort = path.searchParams.get("sort");
      const rank = (a: (typeof ATTACKERS)[number]) =>
        sort === "last" ? a.last_ms : sort === "high" ? a.high : a.sources.length;
      const country = GEO.countries.find((c) => c.code === path.searchParams.get("country"))?.name ?? null;
      const found = path.searchParams.has("country") ? ATTACKERS.filter((a) => a.place === country) : ATTACKERS;
      return json({
        total: found.length, several: found.filter((a) => a.sources.length > 1).length, country,
        attackers: [...found].sort((a, b) => rank(b) - rank(a)),
      });
    }
    if (path.pathname === "/api/health") return json(HEALTH);
    if (path.pathname === "/api/filters") return json(FILTERS);
    if (path.pathname === "/api/ops") return json([]);
    return real(input as RequestInfo, init);
  };

  // A stub that emits rather than erroring: a preview with a dead stream
  // would exercise the reconnect path instead of the feed layout.
  class MockEventSource {
    onopen: (() => void) | null = null;
    onmessage: ((e: MessageEvent) => void) | null = null;
    onerror: ((e: Event) => void) | null = null;
    private timer: number;
    private i = EVENTS.length;
    constructor(readonly url: string) {
      this.timer = window.setInterval(() => {
        const base = EVENTS[this.i % EVENTS.length];
        this.i += 1;
        this.onmessage?.(new MessageEvent("message", {
          data: JSON.stringify({ ...base, uid: `live-${this.i}`, time_ms: Date.now() }),
        }));
      }, 1800);
    }
    addEventListener() {}
    close() { window.clearInterval(this.timer); }
  }
  (window as unknown as { EventSource: unknown }).EventSource = MockEventSource;
}
