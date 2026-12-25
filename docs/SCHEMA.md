# Schema reference

Every mapping decision, and why. Sections 1-8 date from Week 1, 9-10 from Week 2, 11 from Week 3, 12-14 from Week 4.

---

## 1. Event classes

Two OCSF classes, chosen to match what each sensor actually is.

| Sensor | What it observes | OCSF class | `class_uid` |
|---|---|---|---|
| `labctl` | HTTP requests reaching a lab target, read from its access log | HTTP Activity | `4002` |
| `ips` | Packets matched against a signature set, inline | Detection Finding | `2004` |

`type_uid = class_uid * 100 + activity_id`, so a GET observed by labctl is
`400203` and an IPS detection is `200401`.

### Why not one class for both

A tempting shortcut is to emit Detection Findings from both sensors, since
both produce "alerts". That would be wrong twice over:

1. labctl sees mostly **benign** traffic. Forcing benign requests into a
   findings class means either dropping them (losing the baseline an analyst
   needs to answer "what else did this IP do?") or emitting findings with no
   finding, which is meaningless.
2. HTTP Activity has fields — method, path, status, user-agent — that a
   finding has nowhere to put except `unmapped`. Once telemetry lands in
   `unmapped` it stops being queryable, which defeats the point of a schema.

### Why not a Detection Finding *and* an HTTP Activity per hostile request

OCSF's own guidance, from `detection_finding.json`:

> When modeling atomic alerts, you are encouraged to consider using the
> `Security Control` profile with the activity event associated with the
> alert.

A control that observed or acted on an activity should **annotate that
activity**, not duplicate it into a second event. Duplicating would double
every count on the dashboard, which is the same class of error as
non-idempotent ingest.

---

## 2. The `security_control` profile

Both classes carry it. It is what makes "detected" and "blocked" one event
stream with an outcome field, rather than two incompatible pipelines.

| Sensor / situation | `action_id` | `disposition_id` | `is_alert` |
|---|---|---|---|
| IPS `ALERT` (matched, not blocked) | 3 Observed | 0 Unknown | `true` |
| IPS `BLOCK` (firewall rule installed) | 2 Denied | 2 Blocked | `false`: the hit has an `ALERT` line, which is the alert |
| labctl hostile request | 3 Observed | 1 Allowed | `true` |
| labctl benign request | 1 Allowed | 1 Allowed | `false` |

A `BLOCK` line is written after the firewall accepted the block. A message
pushed to the collector is sent before that, so there `blocked` is the
decision; a block that failed is an `ERROR` line in the log and a
`block_failure` in the sensor's health.

**labctl is never `Denied`.** It reads the target's access log after the fact;
it is not inline and cannot block anything. Reporting `Denied` because the
request looked hostile would misrepresent the sensor's capability, and would
make "what fraction of attacks did we actually stop?" — the only metric that
matters for an IPS — silently wrong.

Enum values verified against `ocsf/ocsf-schema@main`:

- `action_id`: 0 Unknown, 1 Allowed, 2 Denied, 3 Observed, 4 Modified, 99 Other
- `disposition_id`: 0 Unknown, 1 Allowed, 2 Blocked, 3 Quarantined, 4 Isolated,
  5 Deleted, 6 Dropped, … (only 0/1/2/6 are encoded in
  `soc_core.ocsf.constants`; values that could not be verified upstream are
  deliberately absent rather than guessed)

---

## 3. Field mapping

### labctl access log → HTTP Activity (4002)

| Access-log field | OCSF path | Notes |
|---|---|---|
| client IP | `src_endpoint.ip` | also emitted as an observable |
| timestamp | `time` | epoch **ms**; combined format carries `+0000` |
| method | `activity_id` | `HTTP_METHOD_ACTIVITY`; unknown → 99 + `activity_name` |
| method | `http_request.http_method` | kept as the literal string too |
| path | `http_request.url.path` | also an observable |
| protocol | `http_request.version` | |
| status | `http_response.code` | plus `status_id` 1/2 on the 400 boundary |
| size | `http_response.length` | |
| user-agent | `http_request.user_agent` | |
| referer | `http_request.referrer` | OCSF spells it with two r's |
| labctl target | `dst_endpoint.hostname` | nearest thing to a destination host |
| classification | `attacks[]`, `enrichments[attack_class]` | via the taxonomy |
| whole line | `raw_data` | verbatim, always |

**GET is `activity_id` 3, POST is 6.** The enum is alphabetical over the IANA
HTTP method registry, not ordered by popularity. Assuming GET=1 is the most
common error in hand-rolled OCSF mappers and it fails silently — the event
still validates, it is just wrong. `tests/test_ocsf.py` pins it.

### IPS log → Detection Finding (2004)

| IPS field | OCSF path | Notes |
|---|---|---|
| `[ts]` | `time` | epoch ms — see §4 |
| `[TYPE]` | `action_id` / `disposition_id` | ALERT vs BLOCK |
| `SRC_IP` | `src_endpoint.ip`, `evidences[0].src_endpoint.ip` | |
| `PORT` | `dst_endpoint.port`, `evidences[0].dst_endpoint.port` | |
| `ATTACK` (rule name) | `finding_info.analytic.name`, `.uid` | |
| taxonomy class | `finding_info.attacks[]`, `attacks[]` | ATT&CK technique + tactic |
| taxonomy label | `finding_info.types[]` | |
| `RESPONSE_TIME` | `enrichments[response_time_ms]` | |
| free-text message | `message` | |
| whole line | `raw_data` | |
| — | `finding_info.uid` | deterministic, see §5 |
| — | `status_id` = 1 (New) | triage lifecycle, not success/failure |

`INFO` and `ERROR` lines are **not** mapped to OCSF. They are the IPS's
operational log — startup banner, firewall failures — and folding them into
the findings pipeline would inflate every alert count. They are parsed by
`mappers/ops.py` into a separate table instead; see §9.

### What the text-log path loses

`soc_core.mappers.ips` is lossy by construction, because the log line simply
does not contain:

- the **pattern** that matched (only the rule name)
- the **payload**
- the **destination IP**
- the rule's port list

`soc_core.emit.emit_ips_detection()` takes the whole rule dict and the
payload, so all of it survives. That is the entire argument for adopting the
native path — see `WEEK1_PLAN.md` §5.

---

## 4. Timestamps

**All `time` values are epoch milliseconds, UTC.** No exceptions.

The two sensors disagree about timezone, and the disagreement is silent:

- `ipsd` writes its log in **local time, without an offset**.
- Apache/nginx combined format writes an **explicit offset** (`+0000`).

Left alone, the same incident lands hours apart in the store and
`correlate_by_source_ip()` returns an empty list — no error, no warning, just
nothing. That is the worst possible failure mode, and it is exactly what
happened the first time this pipeline was run end to end.

`SOC_IPS_LOG_TZ` makes the assumption explicit:

| Value | Meaning |
|---|---|
| unset / `local` | collector host local time — correct when the IPS and collector share a machine |
| `UTC` | the IPS host runs UTC |
| `+05:30` | fixed offset |
| `America/Los_Angeles` | IANA zone name |

A bad value raises rather than falling back, because a silently wrong
timezone is worse than a crash. `tests/test_mappers.py` covers both.

---

## 5. Event identity

```
uid = sha256(source \0 time_ms \0 raw_line)[:32]
```

Stored in `metadata.uid` and used as the store's primary key, so
`INSERT OR IGNORE` is an idempotent upsert.

Why it matters: without it, every collector restart re-ingests the log from
the top and the event count grows without bound. Every number on the
dashboard then becomes false, and nothing in the UI reveals it. This is the
most common defect in home-built SIEM pipelines and it is one line of
`hashlib` to avoid.

`source` is part of the hash so an identical line from two sensors is two
events, not one.

For the native emit path there is no raw line, so the uid is derived from the
structured fields instead (`emit._synthetic_uid`). Same guarantee.

---

## 6. Store columns

Hybrid layout: indexed columns for what gets filtered on, full OCSF document
in `ocsf` so nothing is lost to the column list.

| Column | Source |
|---|---|
| `uid` | `metadata.uid` |
| `time_ms` | `time` |
| `class_uid`, `type_uid`, `activity_id`, `severity_id` | base attributes |
| `source` | `metadata.log_provider` |
| `src_ip` | `src_endpoint.ip` |
| `dst_port` | `dst_endpoint.port` |
| `http_method`, `http_path`, `http_status` | `http_request` / `http_response` |
| `attack_class` | `enrichments[attack_class].value` |
| `technique_uid`, `tactic_uid` | `attacks[0]` |
| `rule_name` | `finding_info.analytic.name` |
| `action_id`, `disposition_id`, `is_alert` | security_control profile |
| `ingested_at_ms` | collector wall clock |
| `ocsf` | the whole event, JSON |

`ingested_at_ms` is separate from `time_ms` on purpose: the gap between them
is collection lag, and being able to measure it is how you notice a collector
has quietly stalled.

Indexes all lead with the filter column and end with `time_ms DESC`, because
every SIEM query is "X, recently".

---

## 7. The attack taxonomy

16 classes plus `unclassified`. Full table in `WEEK1_PLAN.md` §3; the
authoritative source is `soc_core/taxonomy.py`.

Alias lookup is case- and whitespace-insensitive, so a cosmetic rule rename
does not silently unclassify a whole signature family.

An unrecognised label resolves to `unclassified` rather than raising. A
detection pipeline must not crash on an unknown label — the alert still has
to reach the analyst, visibly unclassified.

**`NULL` attack class means benign, not unclassified.** `stats()` labels them
`(benign)` and `(none)` respectively. Conflating the two would hide real
classification gaps inside the expected majority of traffic.

### Three deliberate re-classifications

Mapping forced a re-read of the IPS rule set, and three rules do not mean what
their names suggest:

| Rule | Naive reading | Actual class | Why |
|---|---|---|---|
| `Password File Access (Linux)` (`/etc/passwd`) | path traversal | `credential_access` / T1552.001 | The analyst response is credential-exposure triage, not discovery |
| `Nmap Service Scan` | scanner | `network_discovery` / T1046 | Service enumeration is a different tactic from a web scanner spraying payloads |
| `FTP Bounce Attack` | protocol abuse | `network_discovery` / T1046 | It *is* port scanning, via a third party |

---

## 8. Known detection gaps

Found by unifying the two sensors — the point of a shared taxonomy is that
disagreements between sensors become visible. Both are pinned by tests that
assert the *current* behaviour, so closing the gap makes the test fail and
prompts its deletion.

**1. labctl misses Log4Shell.** The IPS matches `${jndi:`
(`Remote Code Execution (Log4j)`); `labctl.telemetry` has no JNDI signature,
so the same request is classified benign by the web sensor.
→ `tests/test_mappers.py::test_known_gap_labctl_misses_log4shell`

**2. labctl misses percent-encoded payloads.** `classify()` matches against
the raw path, so `1%27%20OR%20%271%27=%271` never hits the SQLi table. In the
sample corpus it is only caught because the user-agent is also sqlmap; the
same payload from a normal-looking client is missed entirely.
→ `tests/test_mappers.py::test_known_gap_url_encoded_payloads_evade_the_path_signatures`

Both are Week 3 work: once both signature sets are Sigma rules, coverage is
one auditable list rather than two hand-maintained Python tables.

---

## 9. Operational events (`ops_events`)

IPS `INFO` and `ERROR` lines land in a **separate table**, never in `events`.

| Column | Notes |
|---|---|
| `uid` | `sha256("ips:ops" \0 time_ms \0 raw)[:32]` — namespaced apart from event uids |
| `level` | `INFO` \| `WARNING` \| `ERROR` |
| `kind` | `startup`, `shutdown`, `block_failure`, `block_timeout`, `log_write_failure`, `matcher_error`, `duplicate_block_skipped`, `packet_drop`, `health`, `info`, `warning`, `error` |
| `src_ip`, `message`, `raw` | as logged |

`kind` classification is deliberately coarse — substring matching against the
strings the IPS actually emits. The goal is "is the
sensor healthy", not a full ops taxonomy; an over-specific classifier would
need updating every time a log string is reworded.

**Why a separate table.** "Total events" and "total alerts" are the first two
numbers an analyst reads. Sensor housekeeping in either makes both wrong.
But dropping these lines entirely leaves the SIEM unable to answer *is my
sensor alive?* — and a SIEM that can't detect a dead sensor is worse than none,
because it shows a reassuring zero.

### Sensor health

`sensor_health()` derives per-sensor status from **both** tables:

| Status | Meaning |
|---|---|
| `healthy` | reported within the window, nothing lost in the last day |
| `degraded` | reporting, but lost packets, alerts, log lines or blocks in the last day; for the collector: records lost in the last day, or a run cut short |
| `down` | the VPS's own check of this sensor failed; for the collector: something on this computer stops it |
| `unreachable` | the last collector run could not reach the VPS |
| `quiet` | the VPS check passes, but no traffic for 12 hours |
| `stale` | silent longer than `SOC_SENSOR_STALE_SECONDS` (default 900) |
| `unknown` | never reported |

`last_seen_ms` takes the newest of a sensor's detections *and* its ops lines.
A healthy IPS on a quiet network emits no findings at all, so judging liveness
on findings alone would report every idle sensor as dead.

---

## 10. Event identity collisions

The uid scheme in §5 assumes a log line plus its timestamp uniquely identifies
an event. For the IPS log that holds — millisecond timestamps, no collisions
observed. For the NCSA combined format it does **not**.

Combined format has one-second timestamp resolution and carries no request id.
Two byte-identical requests in the same second are therefore genuinely
indistinguishable in the file:

```
192.0.2.99 - - [10/Aug/2026:20:19:48 +0000] "GET /vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit HTTP/1.1" 200 512 "-" "Mozilla/5.0"
192.0.2.99 - - [10/Aug/2026:20:19:48 +0000] "GET /vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit HTTP/1.1" 200 512 "-" "Mozilla/5.0"
```

Observed rate on a real `lab_traffic_simulator.py` run: **1 in 237 lines**.

**Resolution: idempotency wins.** A SIEM whose counts grow on every collector
restart is lying about everything; undercounting byte-identical requests within
one second is a bounded, explainable error. The collapse stays.

**But it is reported, not hidden.** `insert_many()` returns
`IngestResult(inserted, already_present, collisions, read)`:

- `already_present` — the uid was already in the store. Expected; this is what
  makes backfill idempotent.
- `collisions` — two events in the *same batch* shared a uid. A source-fidelity
  problem, and a completely different signal.

`soc-ingest backfill` prints an explicit note when `collisions > 0`, so 236 of
237 never looks routine.

**The native emit path does not collide** — `soc_core.emit` derives identity
from structured fields with millisecond time. This is a second, independent
reason the sensors use it.

---

## 11. Detection as code (Week 3)

`rules/*.yml` is the only place a signature is written down. Everything else
is generated from it.

```
rules/*.yml  ──compile:ips────►  IPS/Configurations/rules.json
             ──compile:labctl─►  CLI_lab/labctl/generated_signatures.py
             ──evaluate───────►  soc_core.detect, over stored OCSF events
```

### Sigma subset

Supported: named selections, unbound `keywords:`, modifiers
`contains|startswith|endswith|all|re|cased`, conditions with
`and / or / not / 1 of / all of / <name>* /` parentheses.

**Rejected, not ignored:** `base64offset`, `utf16`, `cidr`, `near`, numeric
comparators, and the correlation extension. A partial implementation that
silently skips an unsupported construct produces a rule that exists in
source, does nothing in production, and looks healthy on every dashboard.

Conditions are parsed by a hand-written recursive-descent parser, never
`eval`'d — `eval` on a rule file is arbitrary code execution from a data file,
which is not theoretical in a tool designed to load rules from a shared repo.

### Custom metadata: `x-soc-platform`

| Key | Purpose |
|---|---|
| `attack_class` | taxonomy uid; validated against `soc_core.taxonomy` |
| `ports` | capture scope for the IPS backend. 443, 636 and 8443 are left out there (encrypted on the wire), and 22 except for `SSH-` banner patterns |
| `pattern_actions` | pattern → `alert` or `block`, for one pattern that is too short to block on |
| `legacy_rule_names` | pattern → the name `rules.json` used before consolidation |
| `targets` | override which backends a rule compiles to |
| `tests.positive` / `tests.negative` | vectors, min 3 of each |

### One ALERT line can stand for many packets

`ipsd` writes the first 10 alerts for one source, port and set of rules, then
one line a minute: `Detected ... from 192.0.2.9:80, 990 more since the last
line`. That line becomes one event, so attack counts are lines, not packets.
The number is in the event's message.

A hit that was blocked is two events, its `ALERT` and its `BLOCK` line, but one
alert. So counts of events, by attack class for example, include both. In a
flood, or once the log is at its size limit, `ipsd` may write the `BLOCK` line
alone; the block is then shown, and counts as no alert.

### Why legacy names are preserved for the IPS but not for labctl

The asymmetry is deliberate and it comes from where each label ends up.

- **IPS rule names are persisted.** They are written into every line of
  `ips_events.log`, and Week 1's taxonomy aliases key off those exact strings.
  Renaming would break re-ingest of historical logs. So the compiler emits
  each pattern under its original name where one exists.
- **labctl labels are not persisted.** They are computed at read time from the
  target's own access log and never written anywhere. There is no history to
  break, so labctl simply adopts the Sigma rule titles.

Compiled names that have no legacy mapping are generated as
`<Rule Title> [n]`. `soc_core.taxonomy` strips the ` [n]` suffix, so a pattern
added after the migration still classifies rather than silently landing in
`unclassified`.

### Field mapping for evaluation

Sigma's `webserver` taxonomy uses W3C extended-log-format field names, so a
rule written here is recognisable to anyone who has read SigmaHQ:

| Sigma field | OCSF source |
|---|---|
| `c-uri` | `http_request.url.path` |
| `c-uri-stem` / `c-uri-query` | split on `?` |
| `c-useragent` | `http_request.user_agent` |
| `cs-method` | `http_request.http_method` |
| `cs-referer` | `http_request.referrer` |
| `sc-status` | `http_response.code` |
| `payload` | `evidences[0].data.payload`, falling back to `raw_data` |

### Normalization

`c-uri`, `c-uri-query`, `c-uri-stem`, `cs-referer` and `payload` are
percent-decoded before matching, and both the raw and decoded forms are
searched.

**Decoded once, never recursively.** Recursive decoding is its own
vulnerability class: `%2525` collapses to `%`, and the matcher ends up
inspecting a string the client never transmitted — inventing detections for
attacks that did not happen. One pass covers the real case (a scanner
URL-encoding its payload) without fabricating anything.

This closed the Week 2 encoding gap. It is a normalization fix, not a rule
fix; no pattern list solves it.

### Rule testing

Sigma has no standard test format, so vectors live in
`x-soc-platform.tests`. CI asserts:

1. every rule fires on all its positives;
2. no rule fires on any of its negatives;
3. every rule has at least 3 of each;
4. no rule fires on *another* rule's negatives (`cross_check`);
5. every `legacy_rule_names` key is still one of the rule's keywords —
   an orphaned key silently drops the name from compiled output.

### Backtest evaluability

`soc-sigma backtest` separates **no match** from **nothing to match**.

An IPS Detection Finding mapped from `ips_events.log` carries the rule name
but not the payload. Measured on a real corpus: **0 of 101** IPS findings had
matchable content, so any payload-based rule scores zero on them. Read
naively, that looks like a rule that is too narrow, and the fix you reach for
is loosening a pattern that was fine.

Events emitted through `soc_core.emit` do carry payloads, and the same rules
fire immediately. This is the Week 1 "the text log is lossy" claim, measured —
and the strongest argument for adopting the native emit hook.

---

## 12. The rule pack (`socd/rulepack.json`)

A third compiler target, consumed by the Rust collector. Same principle as
Week 3: compile, don't interpret. Parsing YAML and walking a condition grammar
per log line is exactly the work compilation exists to remove.

```json
{
  "version": 1,
  "attack_version": "17.1",
  "taxonomy": { "sqli": {"label": "...", "technique_uid": "T1190", "severity_id": 4} },
  "rules": [{
    "id": "...", "title": "SQL Injection Attempt", "kind": "match",
    "attack_class": "sqli", "technique_uid": "T1190", "severity_id": 4,
    "ports": [80, 443, 3306, 5432, 8080],
    "keywords": ["union select", "' or '1'='1"],
    "field_selections": [{"field": "c-useragent", "op": "contains",
                          "require_all": false, "values": ["sqlmap"]}],
    "legacy_names": {"union select": "SQL Injection (Union Based)"}
  }]
}
```

Pre-normalized by the compiler, deliberately:

- keywords are already casefolded, so the matcher never folds at match time;
- field selections are `{field, op, values}` triples, so no condition grammar
  is needed at runtime;
- ports are sorted, so a pack diff is a real change and not a reordering;
- the **taxonomy travels in the pack**, so Rust never hard-codes an attack
  class and cannot drift from `soc_core.taxonomy`.

`version` is checked on load and a mismatch is **fatal**. A collector that
half-understands its rule set is the same failure class as a rule that never
fires: it looks healthy and protects nothing.

`legacy_names` travels too, so a finding produced by `socd` from a historical
IPS rule name resolves to the same attack class the Python path would give it.

---

## 13. The ingest protocol

Line-delimited JSON over localhost TCP, default `127.0.0.1:5140`.

| Field | Meaning |
|---|---|
| `kind` | `hello` \| `ips_detection` \| `http_activity` \| `ops_event` |
| `time_ms` | event time; the sensor's, not the collector's |
| `rule` | for `ips_detection`: `{name, pattern, ports}` — the **whole** rule |
| `payload` | truncated to 2048 on the wire, 512 in stored evidence |

Specified and reference-implemented in Python first
(`soc_core/ingest/protocol.py`, `receiver.py`), so the Rust listener is the
second implementation of a contract that already had tests.

**TCP, not a Unix socket.** A Unix socket is the better fit on Linux and the
obvious pick, but Rust's `UnixListener` is Unix-only and this project is
developed on Windows. Localhost TCP behaves identically everywhere.

**NDJSON, not HTTP.** No dependency on either side, inspectable with `nc`, and
a sensor can write a line and move on. The sensors sit on the packet path; a
blocking round-trip to the SIEM is the coupling this project has refused since
Week 1.

**Delivery: at-most-once, bounded loss on restart.** There is no ack, so
`sendall` into a socket the peer has already closed succeeds locally and the
RST arrives some round-trips later. The client checks for a dead peer before
each send, but in the reference client (`IngestClient`), **measured, a collector restart
costs two messages** — not one, which is what the code looks like it should do.
`ipsd` also waits for the next connection, and counts what it does not send. Closing that gap needs an ack, and an ack is the coupling the protocol exists to avoid. The sensor still
writes its text log, so a restart costs the real-time copy of what was
detected while the collector was away (with `ipsd`, up to 5 s more), never the
forensic record.

**Bounds are security controls, not tuning.** `MAX_LINE_BYTES` (64 KiB) and
the payload truncation exist because the payload field is attacker-controlled
by definition; without them one hostile request could make the collector
allocate without limit. The receiver also drops a client that never sends a
newline, for the same reason.

### Cross-language invariants

Each of these would corrupt data rather than merely behave differently, so
each has a test on both sides:

| Invariant | Why |
|---|---|
| `event_uid = sha256(source \0 time_ms \0 raw)[..32]` | both write to one store; a differing uid breaks `INSERT OR IGNORE` idempotency the first time the collector is swapped, and every event inserts twice |
| `normalize` decodes once, keeps both forms, joins with `\n` | recursive decoding invents detections for attacks never sent |
| GET is `activity_id` 3, POST is 6 | wrong values still produce valid-looking events |
| payload truncated to 512 in evidence | a store-size and queryability bound |
| `MatchKind::LeftmostFirst` | so both languages agree on *which* rule fired, not merely that one did |

---

## 14. Threshold rules

A threshold rule fires on an aggregate over a sliding window. Modelled as a
distinct rule *kind* rather than a field on keyword rules, because it is a
different thing: it needs state, it cannot compile to a stateless matcher, and
one breach is one finding rather than one per contributing event.

```yaml
x-soc-platform:
  kind: threshold
  threshold:
    field: src_ip          # groupable: src_ip | attack_class | technique_uid | source
    count: 8
    window_seconds: 60
    scope: {attack_class: brute_force}
```

**The keywords still compile to the sensors.** They identify *candidates*; the
rate logic escalates them. Excluding the whole rule from the sensor backends
was the first attempt and it was wrong — the sensors then produced no candidate
events, so the threshold had nothing to aggregate and could never fire. The
base detection has to exist for the correlation to have inputs, which is how
correlation works everywhere else too.

**The window slides; it does not bucket.** Fixed buckets are cheaper and wrong
at the edges: 7 events at `:59` plus 7 at `:01` is 14 inside one minute, and a
`GROUP BY` sees two quiet minutes. Two pointers over a sorted timestamp list,
O(n) per group.

**Evaluated over event time, not wall clock.** A backfill of yesterday's logs
must give the same answer as watching them live, or a detection depends on when
you happened to run it.

**Grouping is restricted to indexed columns**, so a threshold query stays one
indexed scan rather than a table scan per rule.

The correlation finding reports `action_id` **Observed** and `disposition_id`
**Unknown**: correlation observed an aggregate, it did not act on anything, and
claiming a disposition would misreport what happened. It carries `count`,
`start_time`, `end_time` and a `rate_per_minute` enrichment.

Deliberately close in shape to Sigma's correlation extension, which is what
this should converge on.

---

## 15. Measuring precision

`samples/benign.log` — 2000 requests, none hostile, generated by
`tools/benign_traffic_generator.py` with a fixed seed so the rate is
comparable run to run.

The corpus is **adversarial toward the rules while staying genuinely benign**:
paths containing `union`, `select`, `system(`, `onload`; absolute URLs in
query parameters; apostrophes in search terms; percent-encoding; a single
relative `../` segment. Random benign noise would score 0% and prove nothing,
so a test asserts the traps are still present — a 0% rate over a corpus that
lost its traps is not evidence.

`soc-sigma falsepositives --corpus samples/benign.log --max-rate 0.5` fails CI
above budget. Current rate: **0.00%**.

The corpus earned its place immediately: the bare `../` pattern inherited from
`rules.json` fired on `/assets/../assets/app.js` 21 times, 1.05%. See §11's
counterpart in `RECAP.md` Week 4 §4 for how that was fixed.
