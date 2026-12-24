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
        (16 attack classes · MITRE ATT&CK techniques)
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

## Setting up

Three projects live here -- this one at the root, with `IPS/` and `CLI_lab/`
as sibling working copies -- and each gets **its own** virtual environment at
`<project>/.venv`. Not one shared environment: they are three separate
repositories with three separate dependency sets, and sharing one would hide
a missing dependency in whichever project failed to declare it.

One command builds all three:

```powershell
.\scripts\setup-venvs.ps1            # Windows
```

```bash
./scripts/setup-venvs.sh              # macOS / Linux
```

Both are idempotent, so re-run after changing a dependency list. `-Recreate`
/ `--recreate` rebuilds from scratch; `-Test` / `--test` also runs each test
suite. The script installs, then verifies by importing each project's key
modules, so it fails loudly rather than leaving a half-built environment that
looks fine.

Then activate the one you want:

| Project | Activate | Dependencies |
|---|---|---|
| soc-platform (root) | `.venv\Scripts\Activate.ps1` | `-e ".[dev,detect,dashboard]"` |
| `IPS/` | `cd IPS; .venv\Scripts\Activate.ps1` | `-r REQUIREMENTS.txt` |
| `CLI_lab/` | `cd CLI_lab; .venv\Scripts\Activate.ps1` | `-e ".[dev]"` |

`.venv/` is gitignored in all three. Two notes worth knowing: the IPS needs
[Npcap](https://npcap.com) for *live* capture but not for its tests or
dashboard, which read logs and synthetic traffic; and `socd/` is Rust, so it
uses `cargo`, not a venv.

### Quick option: one environment, one file

For running everything rather than developing it, `requirements.txt` at the
root installs every Python dependency of all three projects into a single
environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1           # macOS / Linux: source .venv/bin/activate
pip install -r requirements.txt
```

That one environment runs all three test suites (`pytest` from the root,
from `IPS/` and from `CLI_lab/`). It installs third-party packages only, not
the projects themselves, so the console scripts (`soc-ingest`, `labctl`, ...)
come from the per-project setup above. Use the module form instead:
`python -m soc_core.ingest` (also `.detect`, `.dashboard`) from the root,
`python -m labctl.cli` from `CLI_lab/`. The trade-off is the one described above: a shared
environment can hide a dependency a project forgot to declare, so the
separate environments stay the way to develop. `tests/test_requirements.py`
fails if any `pyproject.toml` gains a dependency that `requirements.txt`
does not install.

## How it works

[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — five rendered diagrams and a
worked example following one SQL-injection attempt from the wire, through the
matcher, the OCSF document and the store, to the pixel on the dashboard.

## Running the whole thing

Two commands from a clean checkout:

```powershell
.\scripts\setup-venvs.ps1        # three virtual environments, once
.\scripts\run-stack.ps1          # the platform
```

```bash
./scripts/setup-venvs.sh
./scripts/run-stack.sh
```

Then open **<http://127.0.0.1:5100>**. `Ctrl+C` stops everything.

Six processes start, in an order that matters:

| | Process | Role |
|---|---|---|
| 1 | `soc-ingest listen` | the collector, TCP 5140, writes the event store |
| 2 | `soc-ingest backfill` | the bundled sample logs, so the dashboard has history under "All time" |
| 3 | `soc-dashboard` | HTTP 5100 |
| 4 | `labctl watch` | CLI_lab's live push: follows the access log, pushes each request to the collector |
| 5 | `soc-ingest tail` | the IPS log into the store |
| 6 | two traffic simulators | one per sensor, generating the traffic |

The collector goes first because the sensors push fire-and-forget: start a
sensor before the socket is bound and those events are gone, with no error
anywhere. Both simulators get the same seed deliberately -- they draw source
addresses from one pool, so some addresses land on **both** sensors, which is
what the correlation view exists to find.

Useful flags: `-Fresh` / `--fresh` clears the store first, `-Rate` / `--rate`
sets events per second per sensor, and `-NoTraffic` / `--no-traffic` starts
just the collector and dashboard so you can drive real Docker targets
instead:

```powershell
.\scripts\run-stack.ps1 -NoTraffic
cd CLI_lab; .\.venv\Scripts\Activate.ps1; labctl up juice-shop
```

Afterwards the store is still there:

```powershell
.\.venv\Scripts\python.exe -m soc_core.ingest stats
.\.venv\Scripts\python.exe -m soc_core.ingest correlate     # the payoff
.\.venv\Scripts\python.exe -m soc_core.ingest health
```

**What is not exercised:** live packet capture. The IPS sniffer needs
administrator rights and [Npcap](https://npcap.com), so the stack runs its
traffic simulator writing the same log format the sniffer writes. Everything
downstream -- the matcher, the mappers, the store, the dashboard -- is the
production path.

## Quick start

With the root venv active (`pip install -e ".[dev,detect,dashboard]"` is what
the setup script runs):

```bash

export SOC_IPS_LOG_TZ=UTC          # sample logs are UTC; see docs/SCHEMA.md §4
export SOC_STORE_PATH=soc_events.db

soc-ingest backfill --source ips    --path samples/ips_events.log
soc-ingest backfill --source labctl --path samples/access.log --target juice-shop
soc-ingest stats
soc-ingest health
soc-ingest correlate

soc-dashboard                       # http://127.0.0.1:5100, choose "All time": the samples are from July

soc-sigma validate                  # structure, ATT&CK tags, taxonomy agreement
soc-sigma test                      # 12 rules, 56 positive + 52 negative vectors
soc-sigma coverage                  # rules per attack class / ATT&CK technique
soc-sigma backtest --db soc_events.db
soc-sigma compile --target ips --out ../IPS/Configurations/rules.json
soc-sigma compile --target socd --out socd/rulepack.json
soc-sigma thresholds --db soc_events.db          # rate-based rules
soc-sigma falsepositives --corpus samples/benign.log
```

The dashboard runs on **5100**, so it sits alongside the IPS's own dashboard
(5000) rather than replacing it.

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

  198.51.100.23  07-03 12:00:03 to 07-03 12:00:06  sensors=ips+labctl  events=10  alerts=10  classes=sqli,scanner
  203.0.113.77   07-03 12:00:31 to 07-03 12:00:32  sensors=ips+labctl  events=4   alerts=4   classes=path_traversal,credential_access
  203.0.113.9    07-03 12:00:44 to 07-03 12:00:44  sensors=ips+labctl  events=3   alerts=3   classes=exploit_public_app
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
  taxonomy.py             16 attack classes, ATT&CK map, per-project aliases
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
pytest tests/test_contract.py             # both sensors still match rules/ (needs IPS/ and CLI_lab/ in here)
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
Each carries its own side of the link: `Handling/siem.py` and
`ipsd/src/siem.rs` in IPS, `labctl/siem.py` in CLI_lab.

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
