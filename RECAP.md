# Recap

A running log of what changed each week and **why**. Append a new section at
the end when a week completes — never rewrite an earlier one, even if a later
week reverses the decision. A decision that got reversed is more informative
than one that didn't, and "we tried X, it broke Y, so we moved to Z" is the
answer to the interview question this whole project exists to prepare for.

**Format for each week:**

1. Starting state
2. What was built
3. Decisions and why
4. Discovered problems
5. Deviations from the plan
6. Numbers
7. Open items carried forward

---

## Week 1 — Schema Unification

**Status:** complete
**Deliverable:** new repo `soc-platform`, containing the `soc_core` package
**Result:** 65 tests passing, IPS and labctl events in one store under one taxonomy

---

### 1. Starting state

Two working repos, each with its own Flask dashboard, neither aware of the
other.

**`DaaneshB/IPS`** — signature IPS. 34 rules in `Configurations/rules.json`,
Aho-Corasick matcher, iptables/netsh blocking, a text log written by
`Handling/post_detection.py::log_event()`, and a dashboard that regex-parses
that text log back into dicts in `dashboard/log_reader.py`.

**`DaaneshB/CLI_lab`** — `labctl`. Docker lab-target manager, plus
`labctl/telemetry.py` which parses NCSA combined access logs and classifies
requests against 5 signature groups and 9 scanner user-agents. Its dashboard
tails the access log.

Three problems, all of which Week 1 exists to fix:

**Structured data was being serialized to a string and regex'd back.**
`log_event()` builds `" | SRC_IP: %s | ATTACK: %s"`; `log_reader.py` has a
40-line parser to undo it, including a comment explaining it must scan
right-to-left because the free-text message can itself contain `" | "` (the
startup banner does). That comment was the smell.

**The two projects disagreed about what an attack is called.** IPS said
`SQL Injection (Union Based)`; labctl said `SQL Injection`. Merge the
dashboards as-is and the attack-mix chart shows them as separate wedges.

**Neither project had a datastore.** Both recomputed aggregates from a file on
every `/api/stats` request, bounded by a 5000-event window. That is a log
viewer, not a SIEM.

---

### 2. What was built

```
soc-platform/
  README.md                      overview, quick start, sample output
  WEEK1_PLAN.md                  the roadmap this week executed
  RECAP.md                       this file
  docs/SCHEMA.md                 every field mapping and its rationale
  pyproject.toml                 pip-installable, `soc-ingest` console script
  samples/
    ips_events.log               12 lines: one incident, IPS side
    access.log                   12 lines: the same incident, web side
  soc_core/
    ocsf/constants.py            OCSF enums, each verified upstream
    ocsf/base.py                 shared attributes, deterministic uid, validation
    ocsf/http_activity.py        class 4002 builder
    ocsf/detection_finding.py    class 2004 builder
    taxonomy.py                  11 attack classes + ATT&CK + alias tables
    mappers/ips.py               ips_events.log  -> Detection Finding
    mappers/labctl.py            access.log      -> HTTP Activity
    store/schema.sql             hybrid column + JSON layout
    store/sqlite_store.py        insert / query / stats / correlate
    emit.py                      native hooks (the lossless path)
    ingest/cli.py                soc-ingest: backfill | tail | stats | correlate
  tests/                         5 modules, 65 tests
```

**Zero lines changed in either existing repo.** That was a deliberate
constraint, not an accident — see decision 1.

---

### 3. Decisions and why

#### 3.1 A third repo, not a merge

`labctl` is a lab manager; the IPS is a network sensor. Merging them destroys
two clean single-purpose projects and produces one muddled one. In real SOC
architecture, sensors and the SIEM are separate systems joined by a schema.
Model that; don't collapse it.

Putting `soc_core` inside one of them was also rejected: the other would then
depend on it, which means the IPS depending on a Docker lab CLI (or vice
versa). The shared schema must be the thing both depend on and that depends
on nothing.

#### 3.2 `soc_core` depends on neither project

The mappers parse both log formats **from the outside**. This meant the whole
package could be built and tested against the existing log corpus with both
repos untouched, and it means adoption can be incremental.

The optional native path (`soc_core.emit`) is guarded by one `try/except`:

```python
try:
    from soc_core.emit import emit_ips_detection
    emit_ips_detection(...)
except ImportError:
    pass
```

A sensor that will not boot because the SIEM is missing is a broken sensor.

#### 3.3 OCSF, not ECS

Both are defensible. OCSF won on three grounds:

- It's what CrowdStrike Falcon Next-Gen SIEM, AWS Security Lake and Splunk
  ingest third-party data in. Given the stated goal of making CrowdStrike
  relevant to this project honestly — a Falcon tenant isn't obtainable, but
  emitting the exact format Falcon ingests is, and that's a truthful claim.
- Vendor-neutral, so the project isn't tied to an Elastic deployment that
  isn't running.
- ECS is Elastic's house schema. Excellent if you deploy Elastic, irrelevant
  otherwise. An ECS export adapter is on the roadmap.

#### 3.4 Two OCSF classes, not one

| Sensor | Class | `class_uid` |
|---|---|---|
| labctl | HTTP Activity | 4002 |
| IPS | Detection Finding | 2004 |

Emitting Detection Findings from both was the tempting shortcut and is wrong
twice: labctl sees mostly benign traffic, and forcing it into a findings class
means either dropping the baseline (losing the answer to "what else did this
IP do?") or emitting findings with no finding. And HTTP Activity has fields —
method, path, status, user-agent — a finding can only put in `unmapped`, where
they stop being queryable.

#### 3.5 The `security_control` profile, not a second event per hostile request

From OCSF's own `detection_finding.json`:

> When modeling atomic alerts, you are encouraged to consider using the
> `Security Control` profile with the activity event associated with the alert.

So a control that observed or acted on an activity annotates that activity
rather than duplicating it. Duplicating would double every dashboard count —
the same class of error as non-idempotent ingest.

Concretely:

| Situation | `action_id` | `disposition_id` | `is_alert` |
|---|---|---|---|
| IPS ALERT | 3 Observed | 0 Unknown | true |
| IPS BLOCK | 2 Denied | 2 Blocked | true |
| labctl hostile | 3 Observed | 1 Allowed | true |
| labctl benign | 1 Allowed | 1 Allowed | false |

**labctl is never `Denied`.** It reads the target's access log after the fact
and cannot block anything. Reporting `Denied` because the request looked
hostile would misrepresent the sensor's capability and make "what fraction of
attacks did we actually stop?" — the only metric that matters for an IPS —
silently wrong.

Keeping alert and block as one class with an outcome field, rather than two
classes, is what keeps that question answerable at all.

#### 3.6 Enum values verified upstream, not inferred

Every value in `ocsf/constants.py` was read out of the schema JSON at
`github.com/ocsf/ocsf-schema@main`. A mapper that emits
plausible-but-wrong enums is worse than one that emits nothing: it corrupts
every downstream aggregation silently.

The one that would have bitten: **HTTP GET is `activity_id` 3, POST is 6.**
The enum is alphabetical over the IANA HTTP method registry, not ordered by
popularity. Assuming GET=1 still validates — it's just wrong.
`test_http_get_is_activity_3_not_1` pins it.

Where a value couldn't be verified it was left out rather than approximated.
`DispositionId` therefore defines only 0/1/2/6, which is all this platform
produces.

#### 3.7 Severity is a property of the attack class, not the signature

`sqli` is High everywhere, whether it arrived as `SQL Injection (Time-Based)`
from the IPS or `SQL Injection` from labctl. If severity were per-signature it
would drift the moment a rule was added, and triage priority would depend on
which sensor happened to see the attack first.

#### 3.8 Unclassified degrades, it doesn't raise

An unrecognised label resolves to the `unclassified` class rather than
throwing. A detection pipeline must not crash on an unknown label — the alert
still has to reach an analyst, visibly unclassified. Visibly is the operative
word: it shows up as its own bucket in `stats`, so it can't hide.

The counterpart is `test_every_ips_rule_is_classified`, which fails CI if any
rule in `rules.json` resolves to `unclassified`. Graceful at runtime, strict
at build time.

#### 3.9 `NULL` attack class means benign, not unknown

`stats()` labels a NULL attack class `(benign)` and a NULL technique `(none)`.
The first draft labelled both "unknown", which put 4 ordinary browser requests
in the same bucket as a classification failure. Unknown is a gap to
investigate; benign is the expected majority of traffic. Conflating them hides
real gaps inside noise.

#### 3.10 Deterministic event UIDs

```
uid = sha256(source \0 time_ms \0 raw_line)[:32]
```

Used as the store's primary key, making `INSERT OR IGNORE` an idempotent
upsert. Without it, every collector restart re-ingests from the top, the event
count grows without bound, and every number on the dashboard becomes false
with nothing in the UI revealing it. This is the most common defect in
home-built SIEM pipelines and it costs one line of `hashlib`.

`source` is in the hash so an identical line from two sensors is two events.

#### 3.11 SQLite, hybrid schema

Indexed columns for what gets filtered on, plus the full OCSF document as
JSON so nothing is lost to the column list. Adding a query dimension later is
a column plus a backfill, not a re-ingest from the sensors.

SQLite over OpenSearch because a portfolio project that requires
infrastructure to demonstrate does not get demonstrated. It sits behind a
small interface (`query` / `stats` / `correlate_by_source_ip`) so swapping the
backend is a module replacement, not a dashboard rewrite.

Indexes all lead with the filter column and end `time_ms DESC`, because every
SIEM query is "X, recently".

`ingested_at_ms` is stored separately from `time_ms` on purpose: the gap
between them is collection lag, and measuring it is how you notice a collector
has quietly stalled.

#### 3.12 Operational log lines are not findings

IPS `INFO` and `ERROR` lines are dropped by the mapper. They're real signals
for an ops view, but folding them into the findings pipeline would inflate
every alert count. They're a Week 2 concern.

#### 3.13 Mappers port the existing regexes rather than rewriting them

Both mappers reuse the parsing logic already in `log_reader.py` and
`telemetry.py`, including the right-to-left field scan. Two parsers for one
format is two parsers to keep in sync. Where the labctl signature table had to
be vendored, a test asserts it still matches the original when `CLI_lab` is
importable.

#### 3.14 Three deliberate re-classifications

Mapping forced a re-read of the rule set, and three rules don't mean what
their names suggest:

| Rule | Naive reading | Mapped to | Why |
|---|---|---|---|
| `Password File Access (Linux)` | path traversal | `credential_access` / T1552.001 | The analyst response is credential-exposure triage, not discovery |
| `Nmap Service Scan` | scanner | `network_discovery` / T1046 | Service enumeration is a different tactic from a web scanner spraying payloads |
| `FTP Bounce Attack` | protocol abuse | `network_discovery` / T1046 | It *is* port scanning, via a third party |

---

### 4. Discovered problems

#### 4.1 Timezone mismatch — silent, and found only by running it

`post_detection.log_event()` writes `datetime.now()` — naive local time, no
offset. The combined access-log format carries an explicit `+0000`.

The first end-to-end run put the same incident 7 hours apart in the store and
`correlate_by_source_ip()` returned an empty list. **No error, no warning,
just nothing** — the worst possible failure mode, and one that would have
been trivially mistaken for "correlation doesn't work yet."

Fixed with `SOC_IPS_LOG_TZ` (`local` | `UTC` | `+HH:MM` | IANA zone), resolved
at the edge of the pipeline and nowhere else. Everything downstream is epoch
milliseconds UTC. A bad value raises rather than falling back, because a
silently wrong timezone is worse than a crash.

`test_timezone_override_shifts_the_timestamp` and
`test_bad_timezone_spec_fails_loudly` cover both directions.

#### 4.2 labctl misses Log4Shell entirely

The IPS matches `${jndi:` via `Remote Code Execution (Log4j)`.
`labctl.telemetry` has no JNDI signature, so the identical request is
classified benign by the web sensor.

Neither project could have revealed this alone. It only became visible because
both now describe attacks in the same vocabulary — which is the strongest
argument for the whole exercise.

Pinned by `test_known_gap_labctl_misses_log4shell`, which asserts the
**current** behaviour so that closing the gap in Week 3 fails the test and
prompts its own deletion.

#### 4.3 labctl misses percent-encoded payloads

`classify()` matches against the raw path, so `1%27%20OR%20%271%27=%271` never
hits the SQLi table. In the sample corpus it's only caught because the
user-agent is also sqlmap; the same payload from a normal-looking client is
missed. Same pinning approach.

Both gaps are Week 3 work: once both signature sets are Sigma rules, coverage
is one auditable list rather than two hand-maintained Python tables.

---

### 5. Deviations from the plan

**Added, not planned:** the `SOC_IPS_LOG_TZ` mechanism (4.1) — it was
discovered mid-build and had to be fixed before correlation could work at all.

**Added, not planned:** the two `test_known_gap_*` tests. The plan assumed
mapping would be mechanical; it turned out to surface real detection gaps, and
pinning them was cheaper than a TODO nobody reads.

**Added, not planned:** `correlate_by_source_ip()`. The plan had cross-sensor
correlation as a Week 3 payoff, but once both sources were in one table with a
shared taxonomy it was a single SQL query, and it's the most compelling thing
the project does. Pulled forward.

**Deferred:** the plan's day 5 called for adopting `emit.py` inside both
repos. `emit.py` is written and tested, but neither repo has been modified —
that lands in Week 2 alongside the dashboard work, so both repos change once
rather than twice.

**Scope held:** no dashboard, no Sigma, no Suricata, no OpenSearch. All still
roadmap.

---

### 6. Numbers

| | |
|---|---|
| Tests | 65 passing (63 + 2 that require the sibling repos checked out) |
| Sample corpus | 24 log lines → 22 OCSF events (2 IPS operational lines correctly dropped) |
| Attack classes | 11 + `unclassified` |
| Labels normalized | 34 IPS rule names + 6 labctl labels → 11 classes |
| ATT&CK techniques | 10 distinct |
| Cross-sensor correlations found | 3 attackers, 0 false positives (the benign browser session correctly excluded) |
| Lines changed in `IPS` or `CLI_lab` | 0 |

The headline aggregate: `sqli 8`. Those eight events previously carried five
different labels across two sensors.

Load-bearing tests and what each prevents:

| Test | Prevents |
|---|---|
| `test_every_ips_rule_is_classified` | a new signature silently becoming an "unknown" wedge |
| `test_backfill_is_idempotent` | the collector doubling every count on restart |
| `test_http_get_is_activity_3_not_1` | the classic silent OCSF enum error |
| `test_timezone_override_shifts_the_timestamp` | correlation silently returning nothing |
| `test_importing_soc_core_does_not_touch_disk` | a sensor failing in a read-only container |
| `test_known_gap_*` | two real detection gaps quietly persisting |

---

### 7. Open items carried into Week 2

- [ ] Run `soc-ingest tail` against the **real** simulators in both repos.
      Everything so far is validated against a hand-written sample corpus
      designed to exercise correlation; real logs will surface edge cases it
      doesn't.
- [ ] Adopt `emit.py` in both repos (the `try/ImportError/pass` hook).
- [ ] Add `IPS` and `CLI_lab` as git submodules so the live-rules tests run by
      default instead of skipping.
- [ ] Decide what happens to IPS `INFO`/`ERROR` lines — an ops panel, or
      dropped entirely.
- [ ] Collapse the two Flask dashboards into one store-backed UI.

---

## Week 2 — Unification

**Status:** complete
**Deliverable:** unified store-backed dashboard, sensor-health layer, emit hooks adopted in both sensors
**Result:** 84 tests in `soc-platform`, 72 in `IPS`, 70 in `CLI_lab`; 333 real simulator events in one store

---

### 1. Starting state

Week 1 left a working pipeline with no face on it. Both sensors normalized to
OCSF and landed in one store, but the only way to look at the result was
`soc-ingest stats`. The two per-sensor dashboards still tailed their own log
files and knew nothing about the store.

Five open items were carried forward. All five closed.

Four decisions were taken up front rather than guessed at, and they shaped
everything below:

| Question | Answer |
|---|---|
| How to deliver changes to the two sensor repos | Full modified copies, not patch files |
| Where the unified dashboard lives | New, in `soc-platform`; **keep both** per-sensor dashboards |
| IPS `INFO`/`ERROR` lines | Separate ops table + health panel |
| Dashboard scope | Core + correlation + ATT&CK matrix |

---

### 2. What was built

**`soc-platform` — new:**

```
soc_core/mappers/ops.py              IPS INFO/ERROR -> sensor-health records
soc_core/store/schema.sql            + ops_events table and indexes
soc_core/store/sqlite_store.py       + _build_where(), timeline(), newer_than(),
                                       distinct_values(), sensor_health(),
                                       attack_matrix(), ops writes, IngestResult
soc_core/dashboard/app.py            Flask API over the store (274 lines)
soc_core/dashboard/static/index.html single-file UI (475 lines)
soc_core/ingest/cli.py               + `health` command, ops ingest, collision note
tests/test_dashboard.py              20 tests (163 lines)
tests/test_store.py                  + collision test
pyproject.toml                       + [dashboard] extra, soc-dashboard script
```

**Sensor repos — modified copies in `outputs/integration/`:**

| Repo | Files touched |
|---|---|
| `IPS` | `Handling/siem.py` (new), `Handling/sniffer.py` (+3 imports, emit calls), `tests/test_siem_hook.py` (new) |
| `CLI_lab` | `labctl/siem.py` (new), `labctl/telemetry.py` (+1 import, 1 emit call), `tests/test_siem_hook.py` (new) |

Nothing else changed in either sensor. No touch to `matcher.py`,
`post_detection.py`, `rules.json`, `catalog.yaml`, or either existing
dashboard.

---

### 3. Decisions and why

#### 3.1 Keep both per-sensor dashboards

**Rejected:** deleting them once the unified view existed.

They're not redundant; they're a different scope. Each sensor keeps a local
view that works standalone with no store, no `soc_core`, no collector running.
The unified dashboard is the only view that can show both sensors at once and
the only one that can correlate between them. That maps onto how real
deployments work — a sensor's own console and the SIEM are different tools —
and it means either project still demos on its own, which the READMEs promise.

#### 3.2 The unified dashboard reads the store, never a file

This is the actual difference between Week 1 and Week 2, and it's the whole
justification for the store existing. Tailing a file caps you at one sensor
and one format. Querying the store gives you both sensors, arbitrary filters,
server-side aggregation over the full history rather than a 5000-event window,
and correlation — none of which the file-tailing design can reach.

#### 3.3 Port 5100, not 5000

Both per-sensor dashboards bind 5000. Since decision 3.1 keeps them alive, the
unified view must not collide with either. Small thing; it's the difference
between "run all three side by side" and "one of them crashes."

#### 3.4 Ops events in a separate table

**Rejected:** (a) continuing to drop them, (b) storing them as low-severity
OCSF events in `events`.

"How many events" and "how many alerts" are the two numbers an analyst reads
first. Sensor housekeeping in either makes both wrong — that's why Week 1
dropped these lines. But dropping them leaves the SIEM unable to answer *is my
sensor alive?*, and a SIEM that can't detect a dead sensor is worse than none:
it shows a reassuring zero.

Separate table, separate counts, separate panel. `test_ops_events_never_reach_the_event_counts`
pins it.

#### 3.5 Liveness uses detections *and* ops lines

`sensor_health()` takes the newest of both. A healthy IPS on a quiet network
emits no findings at all, so judging liveness on findings alone reports every
idle sensor as dead. Conversely a sensor emitting nothing but errors isn't
healthy just because it's talking — hence `degraded` as a distinct status from
`healthy` and `stale`.

#### 3.6 One `_build_where()` shared by query, stats and timeline

Forced by a bug found during testing — see §4.1. Three call sites building
their own filter clauses meant three chances to disagree about what the user
selected. One builder, three consumers, one parity test across five filter
combinations.

#### 3.7 The ATT&CK matrix renders the whole taxonomy, not just what fired

**Rejected:** rendering only observed techniques.

An empty cell is information: either the rule set doesn't cover that technique
or nobody has tried it against the lab yet. Both are findings, and both vanish
if the matrix only draws what happened. `/api/attack-matrix` therefore returns
`observed` and `taxonomy` separately and the UI greys out the misses.

#### 3.8 SSE polls the store's rowid cursor, not a file

Ordered by `ingested_at_ms`/rowid rather than event time, deliberately: a
backfill inserts events whose *event* time is old, and the live feed has to
show them as they arrive. Ordering by event time would make backfilled history
invisible to a running dashboard.

Polling a cursor also means the feed picks up **every** sensor writing to the
store, including ones added later, with no change to the stream code.

#### 3.9 Charts on a 15s timer, feed over SSE

Splitting them means a busy sensor doesn't trigger a full chart redraw per
event, which is what makes a live dashboard unusable. The feed stays instant
because that's the part an analyst is actually watching.

#### 3.10 Client-side filter mirror

The SSE stream is unfiltered by design (one stream, many clients). So the
browser re-applies the current filters to each streamed event before showing
it. Without that, setting a filter would quietly stop applying the moment a
new event arrived.

#### 3.11 Emit on the IPS side carries the block *decision*, not the result

`block_ip()` is asynchronous — at emit time the firewall outcome is unknown.
Waiting for it would mean either blocking the packet path on a subprocess or
emitting a second event later and double-counting.

The failure case still surfaces: a failed block is logged as `ERROR`, which
`mappers/ops.py` turns into a `block_failure` on the health panel. So
"detections that were enforced" and "enforcement that failed" are both
answerable, from different tables, without inflating either count.

#### 3.12 `will_block` evaluated once

`threshold_tracker.should_block()` advances the sliding window. Calling it a
second time to tell the SIEM what happened would double-count the hit and trip
the threshold early. Caught while wiring the hook, not in testing — it's the
kind of bug that only shows under load.

#### 3.13 labctl emits from `follow()`, not `annotate()`

`annotate()` is also on the dashboard's per-request read path. Hooking it
there would re-emit the entire access log on every page refresh. `follow()` is
the one place a line is seen exactly once, as it arrives. There's a test
asserting `annotate()` emits nothing.

#### 3.14 The hook warns once, then goes silent

**Rejected:** logging every failure.

A SIEM that's down must degrade the SIEM, not the sensor. But a per-packet
error line turns a storage outage into a log flood — a second incident caused
by the handling of the first. Warn once so it's visible, then stay quiet.

#### 3.15 Idempotency wins over exact counts on the file path

Forced by §4.2. When the source log genuinely cannot distinguish two events,
something has to give. A SIEM whose counts grow on every collector restart is
lying about everything; slightly undercounting byte-identical requests in the
same second is a bounded, explainable error. Idempotency stays — but the
collapse is now *reported* as a collision rather than silently folded into the
duplicate count.

---

### 4. Discovered problems

#### 4.1 `/api/stats` silently ignored every filter except the time window

`store.stats()` only ever accepted `since_ms`, while `store.query()` took the
full filter set. So selecting "labctl, alerts only" filtered the event table
and left every chart and every summary card showing unfiltered totals — with
nothing on screen admitting the two views disagreed.

Worse than a broken filter, because it looks like it works.

Found by a parity check comparing feed length against `stats.total_events`
across filter combinations. Fixed with the shared `_build_where()` (§3.6) and
pinned by `test_feed_and_stats_agree_on_every_filter`.

#### 4.2 Two byte-identical access-log lines in the same second

Running the **real** `lab_traffic_simulator.py` produced 237 lines, of which
one pair was byte-identical:

```
192.0.2.99 - - [10/Aug/2026:20:19:48 +0000] "GET /vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit HTTP/1.1" 200 512 "-" "Mozilla/5.0"
```

The NCSA combined format has one-second timestamp resolution and no request
id. Those two requests are *genuinely indistinguishable in the file* — there
is no information present that separates them. Any event identity derived from
line content must collapse them.

The hand-written Week 1 corpus never produced a collision, which is exactly
why open item #1 said to run the real simulators.

Resolution per §3.15: keep the collapse, but report it. `insert_many()` now
returns `IngestResult(inserted, already_present, collisions, read)` — a
collision (two events in one batch sharing a uid, a source-fidelity problem)
is a different thing from a duplicate (uid already in the store, the expected
result of re-running a backfill). The CLI prints an explicit note rather than
letting 236-of-237 look routine.

Rate on real data: 1 in 237, 0.4%. Zero on the IPS side, whose log has
millisecond timestamps. The native emit hook doesn't collide either.

#### 4.3 The `IPS_SIEM_EMIT=0` kill switch short-circuits before the import

Not a product bug — a test bug, but an instructive one. The first version of
`test_import_is_attempted_only_once` ran with the kill switch set, so the
import was never attempted and the assertion failed on `0 == 1`. The test was
asserting something the environment had already made unreachable.

Worth recording because the fix (explicitly `delenv` in the test) is the
general lesson: a test that depends on an env var must control that env var,
not inherit it.

---

### 5. Deviations from the plan

**Added, not planned:** `IngestResult` and the collision/duplicate
distinction (§4.2). The plan assumed the existing 2-tuple was sufficient; real
data proved it conflated two different situations.

**Added, not planned:** `_build_where()` (§4.1). The plan treated `stats()` as
already filterable. It wasn't.

**Added, not planned:** three static-asset tests — selector/id consistency,
the CDN allowlist, and output escaping. A single-file UI with no build step has
no compiler to catch a renamed id; these are the substitute.

**Added, not planned:** `reset()` on both sensor hooks. Needed so the tests can
toggle the environment without a stale cached lookup, and harmless in
production.

**Not done — carried forward:** git submodules for `IPS` and `CLI_lab`. Adding
them means committing to a repo layout, and the modified sensor copies aren't
merged upstream yet. Doing it now would pin submodules at a commit that
doesn't exist on `main`. Deferred until the sensor changes land.

**Scope held:** no Sigma rules, no Suricata, no SOAR, no OpenSearch. The two
known detection gaps from Week 1 are still open and still pinned by their
tests, as intended — they're Week 3.

---

### 6. Numbers

| | Week 1 | Week 2 |
|---|---|---|
| `soc-platform` tests | 65 | 84 |
| `IPS` tests | 66 | 72 |
| `CLI_lab` tests | 64 | 70 |
| Lines changed in sensor repos | 0 | 2 new modules, 4 lines edited |
| Events in an end-to-end run | 22 (hand-written) | 333 (real simulators) |
| Attack classes exercised | 6 | 11 of 11 |
| ATT&CK techniques observed | 6 | 9 of 9 in the taxonomy |
| Cross-sensor correlations | 3 | 7 |

Real-simulator run: 97 IPS detections + 236 labctl requests + 2 ops records,
185 alerts, 148 benign. Every taxonomy class and every technique fired at least
once — the first evidence the taxonomy isn't over-specified for the rule sets
that feed it.

New load-bearing tests and what each prevents:

| Test | Prevents |
|---|---|
| `test_feed_and_stats_agree_on_every_filter` | charts silently ignoring the filter the user set |
| `test_ops_events_never_reach_the_event_counts` | sensor housekeeping inflating alert counts |
| `test_dashboard_is_read_only` | the console becoming a control plane for the systems under attack |
| `test_every_selector_in_the_js_exists_in_the_html` | a renamed id rendering blanks with no error |
| `test_ui_escapes_rendered_values` | attacker-controlled strings executing in the analyst's browser |
| `test_intra_batch_collision_is_reported_separately` | source-fidelity loss masquerading as a routine duplicate |
| `test_annotate_does_not_emit` | the whole access log re-emitting on every page refresh |
| `test_emit_failure_is_swallowed_and_warned_once` | a storage outage becoming a per-packet log flood |
| `test_sniffer_imports_without_soc_core` | the IPS becoming unrunnable without the SIEM installed |

---

### 7. Open items carried into Week 3

- [ ] Close the two Week 1 detection gaps — labctl misses Log4Shell and
      percent-encoded payloads. Both still pinned by `test_known_gap_*`, which
      will fail when fixed. That's the reminder to delete them.
- [ ] Move both signature sets to Sigma rules loaded at runtime, so coverage
      is one auditable list instead of two hand-maintained Python tables.
- [ ] Add `IPS`/`CLI_lab` as submodules once the sensor changes are merged
      upstream (deferred from Week 2).
- [ ] Timeline bucketing degrades on short runs — a 6-second simulator run
      produces a single 60s bucket. Auto-select bucket size from the query
      window.
- [ ] `/api/event/<uid>` scans the last 1000 events rather than indexing on
      uid. Fine at current scale, wrong by construction.
- [ ] Decide whether the two per-sensor dashboards should link across to the
      unified view, and vice versa.

---

## Week 3 — Detection as Code

**Status:** complete
**Deliverable:** Sigma rule set as the single source of truth, compiled to both sensors; both Week 2 detection gaps closed
**Result:** 130 tests in `soc-platform`, 72 in `IPS`, 73 in `CLI_lab`; 12 rules, 93 compiled patterns, 108 test vectors

---

### 1. Starting state

Two hand-maintained signature tables that nobody could diff against each other:
34 objects in `Configurations/rules.json`, and 5 tuples plus a 9-item
user-agent list in `labctl/telemetry.py`. Different formats, different
languages, no shared review surface.

Week 2 had already proved the cost. Unifying both sensors under one taxonomy
made two disagreements visible that had existed for as long as both projects
had:

- **labctl missed Log4Shell entirely.** The IPS matched `${jndi:`; labctl had
  no JNDI signature.
- **labctl missed percent-encoded payloads.** `classify()` matched the raw
  path, so `1%27%20OR%20%271%27=%271` never hit the SQLi table.

Both were pinned by `test_known_gap_*` tests asserting the *current*
behaviour, on the explicit understanding that closing them would make those
tests fail. Both did. Both are deleted.

Four decisions were taken up front:

| Question | Answer |
|---|---|
| How Sigma fits a 10k pps inline matcher | Sigma as source, compile to native |
| Rule granularity | Consolidate to ~12, keep the 34 names as metadata |
| The three small carried-forward defects | Do all three |
| How detection quality is proven | Per-rule test vectors + coverage report |

---

### 2. What was built

```
rules/                        12 Sigma rules -- the single source of truth
  sqli.yml  xss.yml  path_traversal.yml  credential_access.yml
  cmd_injection.yml  webshell.yml  exploit_public_app.yml
  file_inclusion.yml  brute_force.yml  network_discovery.yml
  scanner_payload.yml  scanner_useragent.yml

soc_core/detect/
  sigma.py                    rule model, loader, strict validator
  evaluate.py                 condition grammar, OCSF field map, normalization
  validate.py                 rule-set checks + test-vector harness
  compile/ips_json.py         -> Configurations/rules.json
  compile/labctl_py.py        -> generated_signatures.py
  cli.py                      soc-sigma: validate|test|coverage|compile|backtest

soc_core/store/sqlite_store.py   + get(), auto_bucket_seconds()
soc_core/dashboard/app.py        indexed drill-down, auto-bucketing, sensor links
soc_core/mappers/labctl.py       classify() now evaluates Sigma, with fallback
soc_core/taxonomy.py             SIGMA_TITLE_ALIASES; one reclassification
tests/test_detect.py             42 tests
```

**Sensor repos:**

| Repo | Change |
|---|---|
| `IPS` | `Configurations/rules.json` regenerated (34 → 93 patterns); dashboard cross-link |
| `CLI_lab` | `labctl/generated_signatures.py` (new, generated); `telemetry.py` consumes it and normalizes; tests updated; dashboard cross-link |

---

### 3. Decisions and why

#### 3.1 Compile Sigma; do not interpret it

**Rejected: a runtime Sigma interpreter in each sensor.** It is the simplest
story — one format, one code path — and it is wrong here. The IPS's throughput
claim rests on an Aho-Corasick automaton doing O(n+z) multi-pattern matching
over raw payloads. Replacing that with a generic YAML-driven evaluator on the
packet path trades a real, measured property for an aesthetic one.

**Rejected: SIEM-side evaluation only.** Leaves both sensors' signature sets
exactly as unmanaged as they were, which was the entire point of the week.

This is also the industry-standard shape: pySigma and sigma-cli treat Sigma as
the vendor-neutral source and convert to Splunk SPL, Elastic DSL, Sentinel KQL
via backends. Nobody ships Sigma YAML *to* the detection engine.

#### 3.2 Consolidate to 12 rules, preserve all 34 names

Five separate SQLi rules differing only in which literal they match is not how
Sigma is written. But Week 1's taxonomy aliases key off the exact strings in
`rules.json`, and those strings appear in every historical `ips_events.log`
line.

So each rule carries a pattern → legacy-name map, and the compiler emits each
pattern under its original name where one exists. The Sigma source is
idiomatic; the compiled artefact is backwards compatible. Neither property had
to be sacrificed.

#### 3.3 Legacy names for the IPS, but not for labctl

The asymmetry looks inconsistent until you ask where each label ends up.

- IPS rule names are **persisted** — written into every log line, keyed on by
  the alias table. Renaming breaks re-ingest of history.
- labctl labels are **computed at read time** from the target's access log and
  never written anywhere. No history to break.

So labctl simply adopts the Sigma rule titles, and its own tests were updated
to match.

#### 3.4 Keyword rules go to both sensors; field-bound rules to one

The IPS inspects raw packet payload and has no parsed user-agent to bind to.
So `c-useragent|contains` compiles to labctl only — and the IPS backend
**reports it as skipped** rather than dropping it. A compiler that quietly
discards a rule leaves a signature that exists in source, is absent in
production, and looks fine on every dashboard.

Same reasoning drives the duplicate-pattern check: two rules claiming one
literal makes the automaton's hit ambiguous, first match wins, and the second
rule is silently dead.

#### 3.5 The parser rejects unsupported Sigma constructs

`base64offset`, `utf16`, `cidr`, `near`, numeric comparators and the
correlation extension are all real Sigma, and all unimplemented here. They
raise rather than being ignored, for the same reason as 3.4 — a rule that
loads cleanly and never fires is the worst outcome in detection engineering,
because everything downstream looks healthy.

#### 3.6 Conditions are parsed, never `eval`'d

`eval` on a rule file is arbitrary code execution from a data file. In a
security tool explicitly designed to load rules from a shared repo, that is
not a theoretical concern. Hand-written recursive descent; there is a test
asserting `eval(` does not appear in the module.

#### 3.7 Normalize once, never recursively

Percent-decoding fixes the encoding gap. Recursive decoding would be its own
vulnerability class: `%2525` collapses to `%`, and the matcher ends up
inspecting a string the client never transmitted — inventing detections for
attacks that did not happen.

One pass, and both the raw and decoded forms are searched, because a literal
`%` in a payload is sometimes itself the signal.

#### 3.8 The encoding gap was fixed in normalization, not in the rules

No pattern list fixes encoding. Adding `%27` variants of every SQLi pattern
would have doubled the rule set and still missed `%2527`, mixed-case `%2F`,
and `+` for space. Fixed once, at field extraction, applied everywhere.

#### 3.9 Negative test vectors are mandatory, minimum three

The positives only prove a rule can fire. The negatives are what catch a rule
that fires on everything — and §4.1 is what happens when you skip them.

Plus `cross_check`: no rule may fire on *another* rule's negative vectors. A
negative is a request its author asserted is benign; a different rule firing
on it means that rule is too broad, and that is invisible when each rule is
only tested against itself.

#### 3.10 The taxonomy learns the Sigma rule titles

Patterns with no legacy name compile to `<Rule Title> [n]`. Without an alias
those land in `unclassified` — invisible until the dashboard grows an
unexplained wedge. `SIGMA_TITLE_ALIASES` is merged into both alias tables (one
dict, not two copies), and `_lookup()` strips the ` [n]` suffix.

#### 3.11 The labctl mapper evaluates Sigma, with a fallback

`soc_core.mappers.labctl.classify()` now runs the rule set. If PyYAML is
missing or the rules directory is absent it falls back to the vendored table
and reports `SIGNATURES_SOURCE == "builtin"`. A collector that refuses to
parse logs because a rule file is missing is worse than one that falls back to
a known-good baseline and says which it used.

Same reason PyYAML is an **optional** dependency (`[detect]`) rather than a
core one: the mappers, store, ingest CLI and dashboard all work without it.

#### 3.12 Timeline bucket size is derived from the span

A 6-second run bucketed at 60s produced one bar; a 30-day window at 60s
produces 43k points. A ladder picks a bucket landing near 30–60 buckets either
way, and the axis label shortens as buckets widen — `HH:MM` is meaningless on
a 1-second bucket and noise on a 1-day one.

---

### 4. Discovered problems

#### 4.1 The inherited patterns fired on ordinary traffic

Writing the negative vectors, as the plan said it would, is what surfaced
this. Nine realistic benign requests, **six false positives**:

| Pattern | Fired on |
|---|---|
| `UNION` | `/api/credit-unions?state=CA`, `/church/communion-times`, `/products?category=unionized-labor`, `/blog/class-reunion-photos` |
| `password=` | every ordinary login form POST |
| `=http://` | every OAuth `redirect_uri` |

These have been in `rules.json` since the IPS was written. Nobody noticed
because the traffic simulators only generate obvious attacks — the corpus
never contained a request about a credit union.

Fixed by tightening all three (`union select` / connection-string context /
scoped inclusion parameter names) and pinning every one of the six as a
negative vector.

**The lesson is about the test corpus, not the patterns.** A detection test
suite made only of attacks measures recall and says nothing about precision.

#### 4.2 An orphaned legacy rule name

`test_ips_backend_preserves_every_legacy_name` failed on
`Cross-Site Scripting (XSS)`: its `legacy_rule_names` key was `<script>` while
the keyword list had `<script`. The name silently vanished from the compiled
output.

Invisible everywhere else — the rule validated, compiled, and passed its own
vectors. Now caught by a validator check that every `legacy_rule_names` key is
one of the rule's keywords.

#### 4.3 Week 1 classified `/etc/shadow` as path traversal

Surfaced when the Sigma rewrite put `/etc/passwd` and `/etc/shadow` in one
rule and the rule-vs-taxonomy agreement check failed.

Week 1 reclassified `Password File Access (Linux)` (`/etc/passwd`) as
credential access, but left `Directory Traversal (Linux)` (`/etc/shadow`) as
path traversal — despite `/etc/shadow` being the strictly more
credential-sensitive of the two. An inconsistency introduced by a decision
that was otherwise correct, and invisible until something forced the two
patterns to sit together.

Reclassified. The rule *name* is unchanged, so historical log lines still
resolve — to the better answer.

#### 4.4 The backtest could not distinguish "no match" from "nothing to match"

The first backtest reported three rules firing on nothing, while the store
showed events in exactly those classes. Both were true.

A Sigma rule matching on payload content cannot fire on an IPS Detection
Finding mapped from `ips_events.log`, because that log line records *which
rule fired*, not *what it fired on*. Measured: **0 of 101** IPS findings in a
real corpus carried matchable content.

Read naively, that looks like a rule that is too narrow — and the fix you
reach for is loosening a pattern that was fine. Now the backtest reports
evaluability separately and names the cause.

The same three rules fire immediately on events emitted through
`soc_core.emit`, which carry the payload. This is the Week 1 "the text log is
lossy" claim converted from a qualitative note into a number, and it is the
strongest argument yet for adopting the native hook.

---

### 5. Deviations from the plan

**Added, not planned:** the pattern-tightening work in §4.1. The plan expected
negative vectors to be a formality; they turned out to be the most valuable
hour of the week.

**Added, not planned:** `cross_check` and the orphaned-legacy-name validator.
Both exist because a test failure showed the existing checks had a hole.

**Added, not planned:** backtest evaluability reporting (§4.4).

**Changed from the plan:** the plan described 11 keyword rules plus 2
field-bound web rules. Shipped as 11 + 1 — the second field-bound rule
(status-code-based scanner detection) turned out to be indistinguishable from
noise on a lab range where 404s are the normal case.

**Not done — still carried:** git submodules for `IPS` and `CLI_lab`. Same
reason as Week 2: the sensor changes are not merged upstream, so submodules
would pin commits that do not exist on `main`.

**Scope held:** no Suricata, no SOAR, no OpenSearch, no enrichment.

---

### 6. Numbers

| | Week 2 | Week 3 |
|---|---|---|
| `soc-platform` tests | 84 | 130 |
| `IPS` tests | 72 | 72 |
| `CLI_lab` tests | 70 | 73 |
| Signature sources of truth | 2 (JSON + Python) | 1 (Sigma) |
| Rules / compiled patterns | 34 + 5 groups, hand-written | 12 rules → 93 patterns |
| Rule test vectors | 0 | 56 positive, 52 negative |
| Known detection gaps | 2 | 0 |
| False positives on benign traffic | 6 of 9 | 0 of 9 |
| Taxonomy classes with a rule | n/a | 11 of 11 |
| ATT&CK techniques with a rule | n/a | 9 of 9 |

Real-simulator run: 335 events, 188 alerts, all 11 attack classes exercised.

New load-bearing tests:

| Test | Prevents |
|---|---|
| `test_no_rule_fires_on_another_rules_benign_vector` | a rule too broad to notice from its own tests |
| `test_all_34_legacy_ips_rule_names_survive_the_migration` | consolidation orphaning a historical rule name |
| `test_parser_rejects_unsupported_modifier_rather_than_ignoring_it` | a rule that exists in source and does nothing in production |
| `test_ips_backend_refuses_duplicate_patterns` | one literal claimed twice, second rule silently dead |
| `test_condition_is_parsed_not_evald` | arbitrary code execution from a rule file |
| `test_normalization_decodes_once` | inventing detections for attacks never sent |
| `test_generated_labctl_module_has_no_imports` | labctl losing the ability to run standalone |
| `test_ips_text_log_findings_carry_no_matchable_content` | misreading "no data" as "rule too narrow" |
| `test_benign_traffic_that_used_to_false_positive` | the six §4.1 false positives returning |

---

### 7. Open items carried into Week 4

- [ ] **Adopt the emit hook for real.** §4.4 turned this from a nice-to-have
      into a measured deficiency: 0 of 101 IPS findings are backtestable
      through the text-log path. Nothing else this project does is limited by
      one integration this small.
- [ ] Rate-based detection. `brute_force` is flagged `experimental` because it
      matches client libraries, not behaviour. A real one needs a count over a
      window, which neither the evaluator nor the compiled artefacts can
      express.
- [ ] Build a **benign** traffic corpus. §4.1 showed the simulators only
      generate attacks, so precision is untested against anything but
      hand-written vectors.
- [ ] Pre-commit hook running `soc-sigma validate && test && compile`, so a
      rule edit and its compiled artefacts can never diverge in a commit.
- [ ] Add `IPS`/`CLI_lab` as submodules once the sensor changes land upstream
      (deferred from Weeks 2 and 3).
- [ ] Suricata rule backend — a third compiler target, and the point where the
      Sigma-as-source decision stops being theoretical.

---

## Week 4 — Native Data Plane

**Status:** complete on the Python side; the Rust crate is **written but never compiled**
**Deliverable:** `socd` Rust collector, ingest socket, threshold rules, benign corpus, CI
**Result:** 196 Python tests passing (8 parity tests skipped pending a build), 76 in `IPS`, 75 in `CLI_lab`, 0.00% false positives over 2000 benign requests

---

### 0. The honest headline

**There is no Rust toolchain in the environment this was built in, and
`rustup.rs` returned 403.** So `socd/` — 2600 lines across ten modules — has
never been through `cargo build`, `cargo test` or `clippy`. Expect compile
errors: borrow checker, trait bounds, a wrong crate API version.

Everything on the Python side of this week is tested and green. The parity
harness and CI are wired to exercise the binary the moment it exists;
`pytest tests/test_parity.py` reports 5 passed, 7 skipped today.

This is recorded first, and repeated at the top of `WEEK4_PLAN.md` and
`socd/README.md`, because a portfolio repo claiming Rust that has never built
is worse than one that doesn't claim it. Every prior week's real value came
from *running* things — the timezone bug, the filter-parity bug, the uid
collision, the six false positives. None of that verification was available
for the Rust.

What did get verified: both frozen contracts, the threshold engine, the
corpus, the CI commands, and the Python half of the benchmark.

---

### 1. Starting state

Week 3 left three carried-forward items and one measured deficiency. The
deficiency was the important one: **0 of 101** IPS findings ingested from
`ips_events.log` carried a payload, so a content-based rule could not fire on
them regardless of how it was written. The text log records which rule fired,
not what it fired on.

The request this week was "rewrite in Rust for improved function", which
needed scoping before anything else — see §3.1.

Four decisions taken up front:

| Question | Answer |
|---|---|
| Which component in Rust | `socd`: collector + matcher. Not the dashboard |
| The existing Python | Keep it, add cross-language parity tests |
| The emit path | A socket, replacing the Python import hook |
| Also this week | CI, benchmark, benign corpus, rate-based detection — all four |

---

### 2. What was built

**`soc-platform`:**

```
socd/                             Rust, 2631 lines, UNCOMPILED
  src/{main,matcher,ocsf,store,ingest,normalize,rulepack,selftest,tail,access_log}.rs
  benches/matcher.rs              criterion throughput bench
  rulepack.json                   compiled rules (committed, drift-checked)
  vectors.json                    111 parity vectors + Python verdicts
  README.md                       build-status warning first

soc_core/detect/compile/rulepack.py   third compiler backend
soc_core/detect/threshold.py          sliding-window rate rules
soc_core/ingest/protocol.py           NDJSON/TCP spec + client
soc_core/ingest/receiver.py           Python reference receiver
soc_core/detect/cli.py                + thresholds, falsepositives, export-vectors
soc_core/store/sqlite_store.py        + threshold_candidates()
tools/benign_traffic_generator.py     2000-line adversarial-benign corpus
tools/benchmark_matcher.py            Python half of the comparison
.github/workflows/ci.yml              5 jobs
tests/test_ingest_protocol.py         26 tests
tests/test_threshold.py               17 tests
tests/test_benign_corpus.py           16 tests
tests/test_parity.py                  12 tests (7 skip without the binary)
rules/brute_force.yml                 promoted to a threshold rule, off experimental
rules/path_traversal.yml              tightened (see §4.1)
```

**Sensor repos:** socket transport in both `siem.py` modules, 6 new tests,
regenerated artefacts.

---

### 3. Decisions and why

#### 3.1 Rust for the collector; Python everywhere else

**Rejected: rewrite all of `soc_core`.** Three to four weeks, and most of it
would be translating declarative code into a language that makes declarative
code harder to read. Rewriting a Flask dashboard in Rust for speed is
indefensible — it is bounded by SQLite and the browser.

**Rejected: the IPS packet path instead.** Genuinely the biggest speedup
available, and it would back the 10k pps claim directly. But it needs libpcap
bindings and root, it lives in another repo, and it is the hardest part of the
system to test. Its own week, once `socd` proves the pattern.

The defensible version of "rewrite it in Rust" is a table of which components
have a throughput property worth paying for. Being able to produce that table
— and to say the dashboard is not on it — is the actual engineering content.

#### 3.2 Keep the Python, add parity tests

**Rejected: delete the Python collector once Rust works.** Cleaner repo, no
dual maintenance — and it makes correctness unprovable. "The Rust version is
faster" is an assertion; "the Rust version is faster *and* returns the same
verdict on 111 vectors" is a result.

`socd selftest` runs the production matcher over exported vectors and prints
verdicts as JSON; a Python test diffs them. The harness compares *which* rules
fired, not merely that something did — two implementations can both say
"malicious" for different reasons, and that surfaces as a wrong attack class
on the dashboard.

The tests skip loudly rather than passing vacuously. A skipped parity test is
honest; one that silently passes without the other implementation is not.

#### 3.3 Contracts in Python first, Rust second

Both cross-language contracts — the rule pack and the ingest protocol — were
specified, implemented and tested in Python before any Rust was written.

Writing Rust against a moving spec would have made every subsequent
disagreement impossible to attribute: is the Rust wrong, or has the spec
changed? It also means both contracts were useful immediately, before `socd`
compiles: the Python receiver speaks the same protocol, so the sensors adopted
the socket path this week.

#### 3.4 A socket, not the import hook

The hook works and fixes the measured 0-of-101 problem, but it makes a sensor
depend on a Python package. The production collector is Rust, so an import
hook cannot reach it at all — and a sensor in any other language could never
use it.

Transport order is socket → import hook → log-only. The last is Week 1's
original behaviour, so a sensor with nothing listening and no `soc_core`
behaves exactly as it always did.

#### 3.5 TCP, not a Unix socket

A Unix socket is the better fit on Linux and the obvious pick. Rust's
`UnixListener` is Unix-only, and this project is developed on Windows.
Localhost TCP behaves identically everywhere and costs microseconds that do
not matter at these rates. Recording the reason because the choice looks
lazy without it.

#### 3.6 Fire-and-forget, and saying what that costs

No ack. An ack would make the sensor's throughput depend on the collector's,
which is backwards — the collector is the thing allowed to be slow.

The cost is stated as measured rather than as designed: see §4.2.

#### 3.7 The socket client does not import `soc_core`

~30 lines of stdlib socket code duplicated into each sensor. Importing the
client from `soc_core` would make the socket path — the one that exists to
remove a Python dependency — depend on Python `soc_core` being installed.
There is a test asserting no `soc_core` import appears in the client.

#### 3.8 The rule pack is pre-normalized, and version-checked fatally

Keywords pre-folded, selections flattened to triples, ports sorted, taxonomy
carried inline so Rust never hard-codes an attack class. All work the compiler
does once instead of the matcher doing per line.

A version mismatch refuses to start. A collector that half-understands its
rule set is the same failure class as a rule that never fires: it looks
healthy and protects nothing.

#### 3.9 Threshold rules are a distinct rule kind

**Rejected: a `threshold:` field on the existing keyword rules.** It would add
a field that can never work in 9 of 11 rules — exactly the
looks-configured-does-nothing state this project keeps refusing.

A threshold rule fires on an aggregate, needs state, and produces one finding
for a group rather than one per event. Modelled accordingly, and deliberately
close to Sigma's correlation extension.

#### 3.10 The window slides rather than bucketing

Fixed buckets are cheaper and wrong at the edges: 7 events at `:59` plus 7 at
`:01` is 14 inside one minute, and a `GROUP BY` sees two quiet minutes. Two
pointers over a sorted timestamp list.

Evaluated over **event time**, not wall clock, so a backfill gives the same
answer as watching live.

#### 3.11 The corpus is adversarial by construction

Random benign noise would score 0% and prove nothing. Every group in the
generator is a trap: `union`-adjacent words, `system(` in documentation URLs,
absolute URLs in query parameters, apostrophes in search terms, a single
relative `../`. A test asserts the traps are still present, because a 0% rate
over a corpus that lost them is not evidence.

Fixed seed by default, so the rate is comparable between runs.

#### 3.12 CI fails on artefact drift

The `rules` job recompiles and runs `git diff --exit-code`. A rule edit and
its compiled outputs can no longer diverge in a commit. That check is what
makes "detection-as-code pipeline" literal rather than aspirational.

The `parity` job additionally fails if the parity suite *skipped* — a skipped
suite passing is the exact false green it exists to prevent.

---

### 4. Discovered problems

#### 4.1 The benign corpus found a false positive within a minute of existing

Bare `../` fires on `/assets/../assets/app.js` — a URL misconfigured
front-ends genuinely emit. **21 hits in 2000 requests, 1.05%**, over budget.

Not a corpus problem. A single `../` that resolves back inside the root is not
traversal; escaping the root requires repetition. Tightened to `../../` and
its encoded and Windows variants. All positive vectors still fire; the rate
went to **0.00%**.

The pattern has been in `rules.json` since the IPS was written, and Week 3's
vector-writing exercise did not catch it because I wrote the negative vectors
by imagining benign traffic rather than generating it. Generating it found in
one run what imagining it missed.

#### 4.2 Reconnect costs two messages, not one

The protocol docstring initially claimed a collector restart loses the single
message in flight. Running it showed **two**: `sendall` into a
half-closed socket succeeds locally, and the RST that reveals the dead socket
takes a round-trip to arrive.

Both the docstring and the test now say two, and the test asserts the bound
rather than the mechanism. Worth recording because the first number was what
the code *looked like* it should do — the same category of error as the Week 2
claim that stats honoured filters.

#### 4.3 Excluding threshold rules from the sensors broke them entirely

First attempt removed threshold rules from both sensor backends, reasoning
that a stateless automaton cannot express a rate.

Correct about the automaton, wrong about the consequence: the sensors then
emitted no `brute_force` candidate events at all, so the threshold had nothing
to aggregate and could never fire. The base detection has to exist for the
correlation to have inputs — which is how correlation works everywhere else
too, and I had just built the thing that proves it.

Fixed: keywords compile as candidates, the rate logic runs over the store, and
the compiler reports the split rather than staying silent. There is a test.

#### 4.4 A threshold finding fed its own threshold

Found by running `soc-sigma thresholds --write` twice. The correlation finding
carries the attack class it was derived from, so storing it put it inside the
next evaluation's scope: the second run reported **32 events where 31 had
happened**, and the count would have climbed on every run.

A detection that counts its own output is a feedback loop, and the numbers it
reports are false. Threshold candidates now exclude `source = 'correlation'`.
The findings are still stored and queryable — excluded from the inputs, not
from the store.

Worth recording because it only appears on the *second* run. A single
end-to-end pass looked correct.

#### 4.5 Env vars read at import time cannot be configured

`SOC_INGEST_PORT` was read at module import in both sensor hooks, which froze
the value before anything could change it. The tests caught it, but the real
victim is an operator who sets the variable in a wrapper script and watches it
be ignored. Moved to resolve time.

#### 4.6 `IngestReceiver.stop()` did not release the port

`stop()` returned while the accept thread was still inside `accept()` holding
the listening socket, so an immediate rebind of the same port failed with
`EADDRINUSE`. Surfaced as a flaky restart test; the real case is restarting
the collector on a fixed port, which is normal operations. `stop()` now joins
the accept loop.

---

### 5. Deviations from the plan

**Not done — the reason this week is incomplete:** `cargo test` and the
published throughput comparison. Both blocked on a toolchain, not on design.
The Python half of the benchmark is committed (12,225 lines/s through the
production classifier), so the comparison is half-filled rather than absent.

**Changed from the plan:** the plan described socket *and* import hook as
alternatives to choose between. Shipped as a chain — socket, then hook, then
log-only — because the hook is already written and tested, and a Python-only
setup with no collector running is a real configuration.

**Added, not planned:** `soc-sigma export-vectors`. The parity harness needed
a shared input carrying Python's verdict; comparing two independently
maintained test suites by hand would have been the alternative.

**Added, not planned:** `soc-sigma falsepositives` as a CI-gating command with
a budget. The plan called for a report; a report nobody fails on is a report
nobody reads.

**Scope held:** no IPS packet path in Rust, no Suricata backend, no
pySigma/Splunk backends, no SOAR, no OpenSearch.

**Still carried, third week running:** git submodules for the sensor repos.
Same reason — the sensor changes are not merged upstream.

---

### 6. Numbers

| | Week 3 | Week 4 |
|---|---|---|
| `soc-platform` tests | 130 | 196 (+8 skipped) |
| `IPS` tests | 72 | 76 |
| `CLI_lab` tests | 73 | 75 |
| Languages | 1 | 2 |
| Rust lines | 0 | 2,631 (uncompiled) |
| Compiler backends | 2 | 3 |
| Benign corpus | none | 2,000 requests |
| False-positive rate | unmeasured | **0.00%** (was 1.05% before §4.1) |
| Rate-based rules | 0 | 1 (`brute_force`, off experimental) |
| Parity vectors | 0 | 111 |
| CI jobs | 0 | 5 |
| Python matcher throughput | unmeasured | 12,225 lines/s |
| Rust throughput | — | **unmeasured — needs a build** |

New load-bearing tests:

| Test | Prevents |
|---|---|
| `test_verdicts_match_on_every_vector` | the two matchers silently diverging |
| `test_the_same_rules_fire_not_merely_the_same_verdict` | agreement on "malicious" for different reasons |
| `test_socd_refuses_a_future_rulepack_version` | a collector half-understanding its rules |
| `test_false_positive_rate_is_within_budget` | a rule that fires on ordinary traffic |
| `test_the_corpus_is_actually_adversarial` | a 0% score that means nothing |
| `test_threshold_rule_keywords_still_compile_to_the_sensors` | §4.3 recurring |
| `test_the_window_slides_rather_than_bucketing` | a rate rule blind at bucket edges |
| `test_a_written_finding_does_not_feed_its_own_threshold` | a correlation rule counting its own output |
| `test_receiver_drops_a_client_that_never_sends_a_newline` | one client growing a buffer without bound |
| `test_socket_client_does_not_import_soc_core` | the socket path acquiring the dependency it removes |
| `test_client_with_nothing_listening_returns_false_and_does_not_raise` | telemetry taking down a packet worker |

---

### 7. Open items carried into Week 5

- [ ] **`cargo build && cargo test` on `socd`.** Everything else here is
      secondary. Until this passes, the Rust is a design document.
- [ ] Publish the throughput comparison once it builds. The Python baseline is
      already committed; a README table with both numbers is the deliverable.
- [ ] Split `socd` into `socd-core` + a thin bin, so the bench can depend on a
      library instead of `#[path]`-including `src/`.
- [ ] Remove the duplicated bootstrap schema in `store.rs` — a build script
      reading `soc_core/store/schema.sql` would keep one copy.
- [ ] Threshold findings reuse the attack class's severity, so a
      `brute_force` candidate and a 43-in-60s breach are both Medium. The
      Week 1 rule that severity is a property of the class is right in
      general and wrong here; needs a deliberate exception rather than a
      quiet override.
- [ ] pySigma backends for Splunk and Elastic. Deferred twice now, and it is
      the highest-value *résumé* item in the backlog — SIEM platform names
      appear in 78% of SOC analyst postings and this project still contains
      none of them.
- [ ] The IPS packet path in Rust, now that the pattern is established.
- [ ] Git submodules (fourth time of asking).

---
---

<!--
  ── Template for the next entry. Copy, fill, append. ──

## Week N — <Title>

**Status:**
**Deliverable:**
**Result:**

### 1. Starting state
What existed going in, and what specifically was wrong with it.

### 2. What was built
Files and structure. Note anything that changed in IPS or CLI_lab.

### 3. Decisions and why
One subsection per decision. State the alternative that was rejected and the
reason — a decision without a rejected alternative isn't a decision.

### 4. Discovered problems
Things that only became visible by building it. Say how each was found.

### 5. Deviations from the plan
Added / deferred / reversed, with reasons. If a Week 1 decision got reversed,
say so here rather than editing Week 1.

### 6. Numbers
Tests, events, coverage, whatever the week produced. Plus the load-bearing
tests and what each prevents.

### 7. Open items carried forward
-->
