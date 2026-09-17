# Week 1 — Schema Unification

**Goal:** one event model, one attack taxonomy, one store. By Friday, an IPS
detection and a labctl HTTP request land in the same table, describe themselves
in the same vocabulary, and carry the same MITRE ATT&CK technique ID.

Nothing visual ships this week. That is deliberate — the dashboard work in
Week 2 is trivial *if and only if* this week is done properly, and impossible
to do well if it isn't.

---

## 0. Where you actually are (audit findings)

I read both repos. Here is the honest state of play.

### IPS (`DaaneshB/IPS`)

| Component | File | Notes |
|---|---|---|
| Rule set | `Configurations/rules.json` | 34 signatures, shape `{name, pattern, ports}` |
| Matcher | `Handling/matcher.py` | Aho-Corasick, returns first rule whose pattern hits *and* whose `ports` contains `dst_port` |
| Response | `Handling/post_detection.py` | `log_event()` writes a **text line**; `block_ip()` shells to iptables/netsh |
| Log format | — | `[ts] [TYPE] msg \| SRC_IP: x \| ATTACK: y \| PORT: z \| RESPONSE_TIME: Nms` |
| Dashboard | `dashboard/log_reader.py` | **Regex-parses that text line back into a dict** |

### labctl (`DaaneshB/CLI_lab`)

| Component | File | Notes |
|---|---|---|
| Parser | `labctl/telemetry.py` | NCSA combined access-log regex |
| Classifier | `labctl/telemetry.py::classify()` | 5 signature groups + 9 scanner user-agents |
| Dashboard | `dashboard/app.py` | Flask + SSE, tails the access log |

### The three problems this week fixes

**1. You serialize structured data to a string and then regex it back.**
`post_detection.log_event()` builds `" | SRC_IP: %s | ATTACK: %s"` and
`dashboard/log_reader.py` has a 40-line parser to undo it — including a
comment explaining that it must scan right-to-left because the free-text
message can itself contain `" | "`. That comment is the smell. A real SIEM
pipeline emits structured events at the source; the text log is a *human*
artifact, not the transport.

**2. Your two projects disagree about what an attack is called.**

| IPS says | labctl says |
|---|---|
| `SQL Injection (Union Based)` | `SQL Injection` |
| `Cross-Site Scripting (XSS)` | `Cross-Site Scripting` |
| `Directory Traversal (Linux)` | `Path Traversal` |
| `Automated SQL Scanner (sqlmap)` | `Automated Scanner` |

Merge the dashboards today and your "attack mix" pie chart shows
`SQL Injection` and `SQL Injection (Union Based)` as two different wedges.
Field normalization is the entire job of a SIEM content engineer, and you
have a real instance of it sitting in your own two repos. Use it.

**3. Neither project has a datastore.** Both tail a file and recompute
aggregates on every `/api/stats` request, bounded by a `MAX_EVENTS=5000`
window. That is a log viewer. A SIEM has a queryable store, and the presence
of one is the difference between "I built a dashboard" and "I built a
pipeline."

---

## 1. Architecture decision: a third repo

**Decision:** create `soc-platform`, a new repo containing a pip-installable
package `soc_core`. Add `IPS` and `CLI_lab` as git submodules later (Week 2).

**Why not merge the two repos?** Because `labctl` is a general-purpose lab
manager and the IPS is a network sensor. Merging them destroys two clean
single-purpose projects and produces one muddled one. In real SOC
architecture, sensors and the SIEM are separate systems joined by a schema —
model that, don't collapse it.

**Why not put `soc_core` inside one of them?** Because then the other one
depends on it, and you've made the IPS depend on a Docker lab CLI (or vice
versa). The shared schema must be the thing both depend on, and depend on
*nothing*.

```
                    soc-platform/soc_core       <- new, this week
                     (schema + taxonomy +
                      mappers + store)
                        ▲            ▲
                        │            │
              ┌─────────┘            └─────────┐
              │                                │
        DaaneshB/IPS                    DaaneshB/CLI_lab
     (network sensor)                  (lab range + web telemetry)
```

`soc_core` has **zero dependencies on either project**. It parses their log
formats from the outside. That is the key design constraint this week — it
means you can build and test the entire thing without touching either repo,
then adopt it incrementally.

---

## 2. Schema decision: OCSF, two classes

**Decision: OCSF 1.x, not ECS.** Both are defensible. OCSF wins here because:

- It's the schema CrowdStrike Falcon Next-Gen SIEM, AWS Security Lake, Splunk
  and Palo Alto ingest third-party data in. It's the honest answer to your
  "make CrowdStrike relevant" goal — you can't get a Falcon tenant, but you
  can emit the exact format Falcon ingests, and say so truthfully.
- It's vendor-neutral, so it doesn't tie the project to an Elastic deployment
  you aren't running.
- ECS is the Elastic house schema. Great if you deploy Elastic; irrelevant
  otherwise.

Add an ECS export adapter in the roadmap, not this week.

### Class mapping

| Source | OCSF class | `class_uid` | Why |
|---|---|---|---|
| labctl access-log request | **HTTP Activity** | `4002` | It is literally an HTTP request/response pair |
| IPS `ALERT` / `BLOCK` | **Detection Finding** | `2004` | A signature engine produced an alert |
| IPS `INFO` / `ERROR` | *not mapped* | — | Operational noise; kept in the store as `unmapped`, out of the finding pipeline |

Verified against the upstream schema (`ocsf/ocsf-schema` @ main):

- `http_activity.activity_id`: Connect=1, Delete=2, **Get=3**, Head=4,
  Options=5, **Post=6**, Put=7, Trace=8, Patch=9 — note **Get is 3, not 1**,
  which is the mistake every hand-rolled mapper makes.
- `detection_finding` extends `finding`: `activity_id` Create=1, Update=2,
  Close=3; `finding_info` is **required**; `status_id` New=1 … Resolved=4.
- `type_uid = class_uid * 100 + activity_id`.

### The interesting modeling call: how to represent a *block*

The OCSF `detection_finding` docs say, verbatim:

> When modeling atomic alerts, you are encouraged to consider using the
> `Security Control` profile with the activity event associated with the alert.

So: an IPS that inspects a packet and drops it is a **security control acting
on a network activity**, not merely a finding. The correct model applies the
`security_control` profile, which gives you (verified from
`profiles/security_control.json`):

- `action_id`: Unknown=0, Allowed=1, **Denied=2**, **Observed=3**, Modified=4, Other=99
- `disposition_id`: Unknown=0, Allowed=1, **Blocked=2**, Quarantined=3,
  Isolated=4, Deleted=5, Dropped=6, …
- `attacks[]` — the ATT&CK array
- `firewall_rule` — the actual rule installed
- `is_alert` — boolean

Therefore:

| IPS event | `action_id` | `disposition_id` | `is_alert` |
|---|---|---|---|
| `ALERT` (detected, under threshold, or `MODE=alert`) | 3 Observed | 0 Unknown | `true` |
| `BLOCK` (firewall rule installed) | 2 Denied | 2 Blocked | `true` |

Being able to explain *that* table in an interview is worth more than any
logo on the resume. It is exactly the reasoning a detection engineer does
when onboarding a new log source.

---

## 3. The unified attack taxonomy

One internal ID per attack class. Both projects' labels alias into it. Every
class carries an ATT&CK technique, tactic, and default OCSF severity.

| Unified ID | Label | ATT&CK | Tactic | Severity |
|---|---|---|---|---|
| `sqli` | SQL Injection | T1190 | TA0001 Initial Access | 4 High |
| `xss` | Cross-Site Scripting | T1059.007 | TA0002 Execution | 3 Medium |
| `path_traversal` | Path Traversal | T1083 | TA0007 Discovery | 4 High |
| `cmd_injection` | Command Injection | T1059 | TA0002 Execution | 5 Critical |
| `webshell` | Web Shell / RCE | T1505.003 | TA0003 Persistence | 5 Critical |
| `exploit_public_app` | Public App Exploitation | T1190 | TA0001 Initial Access | 5 Critical |
| `file_inclusion` | Local/Remote File Inclusion | T1190 | TA0001 Initial Access | 4 High |
| `credential_access` | Credential/Secret Exposure | T1552.001 | TA0006 Credential Access | 4 High |
| `scanner` | Automated Scanning | T1595.002 | TA0043 Reconnaissance | 2 Low |
| `brute_force` | Brute Force | T1110 | TA0006 Credential Access | 3 Medium |
| `network_discovery` | Network Service Discovery | T1046 | TA0007 Discovery | 3 Medium |

All 34 IPS rules and all 6 labctl labels map in. The test suite asserts
**100% coverage of `rules.json`** — if you add a signature and forget to
classify it, CI fails. That test is the thing that keeps the taxonomy honest
as the rule set grows, and it's the kind of guardrail that reads as
engineering maturity.

Example aliasing:

```
IPS  "SQL Injection (Union Based)"   ──┐
IPS  "SQL Injection (Time-Based)"    ──┤
IPS  "SQL Injection (Stacked Queries)"─┼──►  sqli  ──► T1190 / TA0001 / sev 4
labctl "SQL Injection"               ──┘
```

**Note the reclassifications** — mapping forces you to re-read your own rules:

- `Password File Access (Linux)` (`/etc/passwd`) is currently grouped with
  traversal in your head, but it's **credential access (T1552.001)**, not
  discovery. Different tactic, different analyst response.
- `Nmap Service Scan` and `FTP Bounce Attack` are both **T1046 network
  discovery**, not the same thing as a web scanner hitting you with sqlmap.
- `Remote Code Execution (Log4j)`, `XXE`, and `LDAP Injection` are all
  **T1190** — they're exploitation of a public-facing app, whereas
  `RCE (Bash Injection)` is **T1059** post-exploitation command execution.

---

## 4. Store decision: SQLite, hybrid schema

**Decision:** SQLite with a hybrid columnar/JSON layout. Not OpenSearch, not
Postgres — this week.

**Why SQLite:** zero infrastructure, ships in the stdlib, runs on the grader's
machine with no `docker compose up`. Portfolio projects that require
infrastructure to demo don't get demoed. Swap it for OpenSearch in the
roadmap once the query interface is stable.

**Hybrid schema** — indexed columns for the fields you filter on, plus the
full OCSF document as JSON so nothing is lost:

```sql
CREATE TABLE events (
    uid          TEXT PRIMARY KEY,   -- deterministic hash: idempotent re-ingest
    time_ms      INTEGER NOT NULL,
    class_uid    INTEGER NOT NULL,
    type_uid     INTEGER NOT NULL,
    severity_id  INTEGER NOT NULL,
    source       TEXT NOT NULL,      -- 'ips' | 'labctl'
    src_ip       TEXT,
    dst_port     INTEGER,
    attack_class TEXT,               -- unified taxonomy ID
    technique    TEXT,               -- 'T1190'
    action_id    INTEGER,
    disposition_id INTEGER,
    is_alert     INTEGER NOT NULL DEFAULT 0,
    ocsf         TEXT NOT NULL       -- full OCSF JSON document
);
```

**Deterministic UID** = SHA-256 of `(source, raw log line, time)`, truncated.
This makes re-ingest idempotent: re-run the backfill on the same log twice
and you get the same row count. Without it, every dashboard restart doubles
your event count and every number on screen is a lie. This is the single
most common bug in home-built SIEM projects.

---

## 5. Integration points between the two projects

Two adoption paths, in order. Build both — path A this week, path B as the
stretch.

### Path A — parse-based (no changes to either repo)

`soc_core` reads `ips_events.log` and the labctl access log from the outside
and maps them. Works today, zero coupling, and proves the mappers against
your *existing* log corpus.

Cost: lossy. The IPS text format doesn't carry the rule that matched (only
its name), the payload, or the destination IP.

### Path B — native emit (small change to each repo)

`soc_core.emit.emit_ips_detection(...)` called directly from the IPS at
detection time. Structured in, structured out, no regex.

Concretely, in `Handling/post_detection.py`:

```python
# keep the human-readable line exactly as-is — it's the forensic artifact
log_event(msg, event_type="ALERT", src_ip=ip, attack_type=rule["name"], port=port)

# ...and additionally emit the structured event, if soc_core is installed
try:
    from soc_core.emit import emit_ips_detection
    emit_ips_detection(rule=rule, src_ip=ip, dst_port=port,
                       payload=payload, blocked=False, response_time_s=dt)
except ImportError:
    pass          # IPS still runs standalone with no soc_core dependency
```

That `try/ImportError/pass` is the whole integration contract: **the IPS
never hard-depends on the SIEM.** A sensor that won't boot because the SIEM
is missing is a broken sensor, and interviewers notice that design instinct.

Same for labctl — call `emit_http_activity()` from `telemetry.annotate()`.

### The shared field that joins them

`src_ip` + a 60-second time bucket. When sqlmap hits Juice Shop:

- labctl emits **HTTP Activity 4002** — the request, path, user-agent, 200/500
- IPS emits **Detection Finding 2004** — the signature that fired, the block

Same `src_ip`, same second, `attack_class = sqli` on both. That correlation —
*network sensor and application log agreeing on one attacker* — is the entire
demo, and it only exists because the taxonomy is shared. Week 3's Sigma rules
fire on the joined view.

---

## 6. Day-by-day

| Day | Work | Done when |
|---|---|---|
| **1** | Scaffold `soc-platform`, `pyproject.toml`, `soc_core/ocsf/constants.py` with the verified enums, `base.py` builder | `build_base_event()` produces a valid skeleton; `type_uid` computed correctly |
| **2** | `taxonomy.py`: 11 classes, ATT&CK table, IPS + labctl alias maps. Test asserting all 34 rules covered | `pytest tests/test_taxonomy.py` green, coverage test passes |
| **3** | `mappers/ips.py` + `mappers/labctl.py`. Reuse the *existing* regexes from both repos — do not rewrite parsing | Sample lines from both projects map to valid OCSF |
| **4** | `store/sqlite_store.py` — schema, idempotent insert, `query()` with filters. Ingest CLI: `backfill` + `tail` | Backfill twice, row count unchanged |
| **5** | `emit.py` native hook, `docs/SCHEMA.md`, full test pass, end-to-end run against both simulators | Both simulators running, one store, `soc-ingest stats` shows both sources |

Realistically days 3–4 will bleed. That's fine; the taxonomy (day 2) is the
one you must not rush, because everything downstream is defined in terms of it.

---

## 7. Exit criteria

You are done with Week 1 when all of these are true:

- [ ] `pytest` green, including the 34/34 rule-coverage assertion
- [ ] `soc-ingest backfill --source ips --path ips_events.log` writes rows
- [ ] `soc-ingest backfill --source labctl --path access.log` writes rows
- [ ] Running either backfill **twice** does not change the row count
- [ ] `soc-ingest stats` shows events from both sources with a shared
      attack-class breakdown
- [ ] Every event in the store validates against the OCSF required-field set
- [ ] `docs/SCHEMA.md` documents every field and every mapping decision
- [ ] Neither `IPS` nor `CLI_lab` has gained a hard dependency on `soc_core`

---

## 8. Explicitly NOT this week

Keep these in `ROADMAP.md` so the scope stays honest:

- The unified dashboard (Week 2)
- Sigma rules / detection-as-code (Week 3)
- Suricata, Zeek, Vector, Shuffle, TheHive (roadmap)
- OpenSearch (roadmap — SQLite first, behind the same query interface)
- Enrichment (AbuseIPDB / GreyNoise) (roadmap)

---

## 9. What this week is worth on the resume

Not "built a dashboard." This:

> Designed an OCSF-conformant event pipeline unifying two independent security
> telemetry sources (signature IPS, web access logs) into a single normalized
> schema; built an attack taxonomy mapping 40 vendor-specific detection labels
> to 11 normalized classes and MITRE ATT&CK techniques, with CI enforcing
> complete rule coverage.

Every clause is verifiable by reading the repo. That is the standard to hold
the whole project to.

---

### References

- OCSF schema source: <https://github.com/ocsf/ocsf-schema>
- `security_control` profile: `profiles/security_control.json`
- Modeling alerts guidance: <https://github.com/ocsf/ocsf-docs/blob/main/articles/modeling-alerts.md>
- MITRE ATT&CK Enterprise: <https://attack.mitre.org/>
