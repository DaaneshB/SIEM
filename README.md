# soc-platform

The schema layer that joins two independent security sensors into one SIEM.

- **[DaaneshB/IPS](https://github.com/DaaneshB/IPS)** — a signature-based
  intrusion prevention system. Inline, blocks at the firewall.
- **[DaaneshB/CLI_lab](https://github.com/DaaneshB/CLI_lab)** — `labctl`, a
  Docker-based vulnerable-target range with HTTP access-log telemetry.

Each already has its own dashboard. Neither can answer the one question that
matters: *is the traffic my network sensor is alerting on the same traffic my
application logs are seeing?*

`soc_core` answers it by normalizing both into
[OCSF](https://ocsf.io/) — the schema CrowdStrike Falcon Next-Gen SIEM, AWS
Security Lake and Splunk ingest third-party data in — under one attack
taxonomy mapped to MITRE ATT&CK.

```
        DaaneshB/IPS                          DaaneshB/CLI_lab
    (inline network sensor)              (lab range + web telemetry)
              │                                      │
      ips_events.log                           access.log
              │                                      │
              ▼                                      ▼
      mappers.ips ──────► OCSF 2004        mappers.labctl ──► OCSF 4002
      emit.emit_ips_       Detection        emit.emit_http_     HTTP
      detection()          Finding          activity()          Activity
              │                                      │
              └──────────────┬───────────────────────┘
                             ▼
                  soc_core.taxonomy
        (11 attack classes · MITRE ATT&CK techniques)
                             ▼
                  soc_core.store.EventStore
              (SQLite · idempotent · queryable)
                             ▼
              unified dashboard  ·  Sigma rules  ·  SOAR
                   (soc_core.dashboard)  (rules/)     (roadmap)
```

Signatures live once, in `rules/*.yml`, and are compiled to each sensor's
native format — the IPS keeps its Aho-Corasick automaton, labctl keeps its
substring table, and neither runs a YAML interpreter on the hot path.

```
rules/*.yml ──► IPS/Configurations/rules.json      (literal patterns + ports)
            ──► CLI_lab/labctl/generated_signatures.py
            ──► socd/rulepack.json                 (the Rust collector)
            ──► soc_core.detect  (full Sigma over stored OCSF events)
```

Collection and matching run in **Rust** (`socd/`); the rule tooling, query API
and dashboard stay in Python. The split is the engineering decision, not the
language — rewriting a Flask app in Rust for speed would be indefensible. See
[WEEK4_PLAN.md](WEEK4_PLAN.md) §0.

**`socd` has not been compiled yet** — it was written without a Rust
toolchain available. The parity harness and CI are wired to exercise it the
moment `cargo build` succeeds. See [socd/README.md](socd/README.md).

**Design constraint:** `soc_core` depends on neither project. It parses their
log formats from the outside, and the optional native hook is guarded by a
`try/ImportError/pass`. A sensor that will not boot because the SIEM is
missing is a broken sensor.

---

## Quick start

```bash
pip install -e ".[dev]"

export SOC_IPS_LOG_TZ=UTC          # sample logs are UTC; see docs/SCHEMA.md §4
export SOC_STORE_PATH=soc_events.db

soc-ingest backfill --source ips    --path samples/ips_events.log
soc-ingest backfill --source labctl --path samples/access.log --target juice-shop
soc-ingest stats
soc-ingest health
soc-ingest correlate

soc-dashboard                       # http://127.0.0.1:5100

soc-sigma validate                  # structure, ATT&CK tags, taxonomy agreement
soc-sigma test                      # 12 rules, 56 positive + 52 negative vectors
soc-sigma coverage                  # rules per attack class / ATT&CK technique
soc-sigma backtest --db soc_events.db
soc-sigma compile --target ips --out ../IPS/Configurations/rules.json
soc-sigma compile --target socd --out socd/rulepack.json
soc-sigma thresholds --db soc_events.db          # rate-based rules
soc-sigma falsepositives --corpus samples/benign.log
```

The dashboard runs on **5100**, so it sits alongside either per-sensor
dashboard (both bind 5000) rather than replacing them.

Against your own running systems:

```bash
soc-ingest tail --source ips    --path /path/to/ips_events.log --verbose
soc-ingest tail --source labctl --path "$LABCTL_ACCESS_LOG" --target juice-shop
```

## What it produces

```
$ soc-ingest stats
events: 22   alerts: 18
window: 2026-07-03 12:00:03 .. 2026-07-03 12:00:50 UTC

by source            by attack class        by ATT&CK technique
  labctl  12           sqli                8    T1190      10
  ips     10           (benign)            4    T1083       4
                       path_traversal      4    (none)      4
                       exploit_public_app  2    T1595.002   2
                       scanner             2    T1552.001   1
                       credential_access   1    T1059.007   1
                       xss                 1
```

`sqli 8` is the headline. Before the shared taxonomy those eight events were
`SQL Injection (Union Based)`, `SQL Injection (Boolean Blind)`,
`SQL Injection (Time-Based)`, `SQL Injection (Comment-Based)` and
`SQL Injection` — five labels for one attack, two of them from different
sensors watching the same request.

```
$ soc-ingest correlate
cross-sensor correlations (window=60s)

  198.51.100.23  12:00:03  sensors=ips+labctl  events=10  alerts=10  classes=sqli,scanner
  203.0.113.77   12:00:31  sensors=ips+labctl  events=4   alerts=4   classes=path_traversal,credential_access
  203.0.113.9    12:00:44  sensors=ips+labctl  events=3   alerts=2   classes=exploit_public_app
```

Three attackers, each independently confirmed by an inline network sensor and
an application access log. Neither project can produce that alone. The benign
browser session at `192.0.2.14` correctly does **not** appear.

---

## Layout

```
rules/                    Sigma rules -- the single source of truth for signatures
socd/                     Rust collector: tail, listen, match, write OCSF
  src/matcher.rs            one Aho-Corasick automaton over every rule
  src/ingest.rs             NDJSON/TCP listener
  rulepack.json             compiled rules (committed; CI checks for drift)
  vectors.json              parity vectors + Python verdicts
tools/
  benign_traffic_generator.py   2000-line adversarially-benign corpus
  benchmark_matcher.py          the Python half of the throughput comparison
soc_core/
  detect/
    sigma.py              rule model, loader, strict validator
    threshold.py          rate-based rules over a sliding window
    compile/rulepack.py   -> socd/rulepack.json
    evaluate.py           condition grammar, OCSF field mapping, normalization
    validate.py           rule-set checks and the test-vector harness
    compile/ips_json.py   -> Configurations/rules.json
    compile/labctl_py.py  -> generated_signatures.py
    cli.py                soc-sigma: validate | test | coverage | compile | backtest
  dashboard/
    app.py                Flask API over the store (read-only, localhost)
    static/index.html     single-file UI, Chart.js, SSE
  ocsf/
    constants.py          enums, each verified against ocsf/ocsf-schema@main
    base.py               shared attributes, deterministic uid, validation
    http_activity.py      class 4002 builder
    detection_finding.py  class 2004 builder
  taxonomy.py             11 attack classes, ATT&CK map, per-project aliases
  mappers/
    ips.py                ips_events.log  -> Detection Finding
    labctl.py             access.log      -> HTTP Activity
    ops.py                IPS INFO/ERROR  -> sensor-health records
  store/
    schema.sql            events + ops_events, hybrid column + JSON layout
    sqlite_store.py       insert / query / stats / correlate / health / matrix
  emit.py                 native hooks for both projects (lossless path)
  ingest/protocol.py      NDJSON/TCP spec + client (the cross-language contract)
  ingest/receiver.py      Python reference receiver
  ingest/cli.py           soc-ingest: backfill | tail | stats | health | correlate
```

## Tests

```bash
pytest                                    # 196 passed, 8 skipped
cd socd && cargo test                     # once the crate builds
IPS_RULES_PATH=../IPS/Configurations/rules.json pytest   # validate against live rules
PYTHONPATH=../CLI_lab pytest              # validate against live labctl signatures
```

The load-bearing ones:

| Test | Guards against |
|---|---|
| `test_every_ips_rule_is_classified` | a new signature silently becoming an "unknown" wedge on the dashboard |
| `test_backfill_is_idempotent` | the collector doubling every count on restart |
| `test_http_get_is_activity_3_not_1` | the classic silent OCSF enum error |
| `test_timezone_override_shifts_the_timestamp` | correlation silently returning nothing |
| `test_importing_soc_core_does_not_touch_disk` | a sensor failing in a read-only container |
| `test_log4shell_is_detected` / `test_url_encoded_payloads_are_detected` | the two Week 2 detection gaps, now closed and pinned |
| `test_feed_and_stats_agree_on_every_filter` | charts silently ignoring the filter the user set |
| `test_dashboard_is_read_only` | the console becoming a control plane for the systems under attack |
| `test_ops_events_never_reach_the_event_counts` | sensor housekeeping inflating alert counts |
| `test_no_rule_fires_on_another_rules_benign_vector` | a rule too broad to notice from its own tests |
| `test_all_34_legacy_ips_rule_names_survive_the_migration` | consolidation orphaning a historical rule name |
| `test_parser_rejects_unsupported_modifier_rather_than_ignoring_it` | a rule that exists in source and does nothing in production |
| `test_ips_text_log_findings_carry_no_matchable_content` | misreading "no data" as "rule too narrow" |
| `test_verdicts_match_on_every_vector` | the Rust and Python matchers silently diverging |
| `test_false_positive_rate_is_within_budget` | a rule that fires on ordinary traffic |
| `test_the_corpus_is_actually_adversarial` | a 0% score that means nothing because the traps left |
| `test_threshold_rule_keywords_still_compile_to_the_sensors` | a correlation rule with no candidate events to aggregate |

## Documentation

- **[WEEK1_PLAN.md](WEEK1_PLAN.md)** — the roadmap: audit findings,
  architecture decisions, day-by-day plan, exit criteria
- **[WEEK4_PLAN.md](WEEK4_PLAN.md)** — why Rust for the collector and not the
  dashboard, the two frozen contracts, the parity strategy
- **[WEEK3_PLAN.md](WEEK3_PLAN.md)** — detection-as-code: why compile rather
  than interpret, rule consolidation, the test-vector convention
- **[RECAP.md](RECAP.md)** — running decision log, appended each week: what
  changed, why, what broke, and what was deferred
- **[docs/SCHEMA.md](docs/SCHEMA.md)** — every field mapping and the reasoning
  behind it, including the known detection gaps

## Sensor integration

The two sensors live in their own repositories and are **not** vendored here.
[`integration/`](integration/) carries applyable patches against each, the
changed files on their own, and [INTEGRATION.md](integration/INTEGRATION.md)
explaining every change.

Neither sensor gains a hard dependency on this project:
`IPS_SIEM_EMIT=0` / `LABCTL_SIEM_EMIT=0` disable the hook, and both suites
pass with `soc_core` uninstalled and nothing listening on the ingest socket.

## Roadmap

- **Week 2** — ~~unified store-backed dashboard, sensor health, emit hooks~~ ✅
- **Week 3** — ~~Sigma rules as the single source, compiled to both sensors;
  both known detection gaps closed~~ ✅
- **Week 4** — ~~Rust collector, ingest socket, rate-based detection, benign
  corpus, CI~~ ✅ *(Rust crate written but not yet compiled)*
- **Week 4** — one automated response path, recorded end-to-end demo
- Later — Suricata/Zeek telemetry, an ECS export adapter, OpenSearch behind
  the same query interface, [Shuffle](https://shuffler.io/) SOAR playbooks,
  AbuseIPDB/GreyNoise enrichment

## References

- [OCSF schema](https://github.com/ocsf/ocsf-schema) — enums verified against `main`
- [Modeling alerts with OCSF](https://github.com/ocsf/ocsf-docs/blob/main/articles/modeling-alerts.md)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/) v17.1
