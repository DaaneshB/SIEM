# Week 3 — Detection as Code

**Goal:** the signature sets stop being Python literals maintained in two
places and become Sigma rules maintained in one. Everything else this week
follows from that.

---

## 0. Starting state

Two hand-maintained signature tables that nobody can diff against each other:

| | IPS | labctl |
|---|---|---|
| Where | `Configurations/rules.json` | `labctl/telemetry.py::_SIGNATURES` |
| Shape | 34 objects `{name, pattern, ports}` | 5 tuples + a 9-item user-agent list |
| Format | project-specific JSON | Python literals in a module |
| Coverage review | read both files, compare by eye | same |

Week 2 proved the cost of that. Unifying the two sensors under one taxonomy
made two disagreements visible that had been invisible for as long as both
projects existed:

- **labctl misses Log4Shell.** The IPS matches `${jndi:`; labctl has no JNDI
  signature at all.
- **labctl misses percent-encoded payloads.** `classify()` matches the raw
  path, so `1%27%20OR%20%271%27=%271` never hits the SQLi table.

Both are pinned by `test_known_gap_*` tests that assert the *current*
behaviour. Closing them makes those tests fail, which is the reminder to
delete them. That happens this week.

---

## 1. The architecture decision: Sigma as source, compile to native

**Decision:** rules live once, in Sigma YAML. A compiler emits each sensor's
native format. `soc_core` additionally evaluates full Sigma over stored OCSF
events.

```
                       rules/*.yml                  <- single source of truth
                    (Sigma, ATT&CK-tagged)
                            │
        ┌───────────────────┼───────────────────┐
        ▼                   ▼                   ▼
  compile:ips        compile:labctl      soc_core.detect
        │                   │             (full evaluator)
        ▼                   ▼                   ▼
 Configurations/    labctl/generated_    OCSF events in
   rules.json        signatures.py         the store
        │                   │                   │
        ▼                   ▼                   ▼
  Aho-Corasick        substring table    rich conditions:
   @ 10k pps          @ log-read speed    AND / NOT / counts
```

**Rejected: a runtime Sigma interpreter inside each sensor.** It's the
simplest story to tell — one format, one code path — and it is the wrong
call here. The IPS's whole performance claim rests on an Aho-Corasick
automaton doing O(n+z) multi-pattern matching over raw packet payloads.
Replacing that with a generic YAML-driven evaluator on the packet path
trades a real, measured property (10k pps) for an aesthetic one. Sensors
should run compiled artefacts; that is what compilation is for.

**Rejected: SIEM-side evaluation only.** Leaves both sensors' signature sets
exactly as unmanaged as they are today, which was the entire point of the
week.

**Why this is the industry-standard shape.** It is what `sigma-cli` and
pySigma do: Sigma is the vendor-neutral source, and backends convert to
Splunk SPL, Elastic DSL, ES|QL, Sentinel KQL, and so on. Nobody ships Sigma
YAML *to* the detection engine. Building two backends for two real consumers
is a much stronger claim than interpreting YAML at runtime, and it's the
architecture a detection engineer is actually asked about.

---

## 2. Rule consolidation

**Decision:** ~13 rules, one per attack class, with the 34 original IPS rule
names preserved as per-pattern metadata.

Today the IPS has five separate SQL-injection rules that differ only in which
literal they match. That is not how Sigma is written — one rule carries a
selection block with many patterns. Consolidating gives:

```yaml
detection:
  keywords:
    - 'UNION'
    - "' OR '1'='1"
    - 'WAITFOR DELAY'
    - '; DROP TABLE'
    - "' OR 1=1--"
    - 'union select'
    - ' or 1=1'
  condition: keywords
```

**The name-preservation problem.** Week 1's taxonomy aliases key off the
exact strings in `rules.json` (`"SQL Injection (Union Based)"` → `sqli`), and
those strings appear in every historical `ips_events.log` line. Renaming
would break re-ingest of existing logs and invalidate the alias table.

So each rule carries a pattern→legacy-name map:

```yaml
x-soc-platform:
  attack_class: sqli
  legacy_rule_names:
    "UNION": "SQL Injection (Union Based)"
    "' OR '1'='1": "SQL Injection (Boolean Blind)"
```

The IPS backend emits one `rules.json` entry per pattern using the legacy
name, so the compiled output is byte-comparable to what the IPS ships today
and every existing log line still resolves. The Sigma source is idiomatic;
the compiled artefact is backwards-compatible. Both properties matter and
neither has to be sacrificed.

`test_every_ips_rule_is_classified` continues to guard the alias table, and a
new test asserts every legacy name in the rule set is one the taxonomy knows.

---

## 3. Which rules go to which sensor

The two sensors match differently, and the rule set has to be honest about it.

| Sigma construct | IPS | labctl |
|---|---|---|
| `keywords:` (unbound) | ✅ literal patterns for the automaton | ✅ substring table over path + request line |
| `c-useragent\|contains` | ❌ no parsed UA on the packet path | ✅ scanner table |
| `sc-status`, `cs-method` | ❌ | ✅ |

So:

- **Keyword rules** (11, one per attack class) compile to *both* sensors.
  Both do substring search over request text; that is genuinely the same
  operation.
- **Field-bound web rules** (2) compile to labctl only, and the IPS backend
  reports them as unsupported rather than silently dropping them. A compiler
  that quietly discards a rule is worse than one that fails.

Field names follow Sigma's `webserver` taxonomy — `c-uri`, `c-useragent`,
`cs-method`, `sc-status` — which are the W3C extended-log-format names, not
invented ones. `soc_core.detect` maps OCSF onto them.

---

## 4. Closing the two gaps

**Log4Shell** is a rule-set problem: add `${jndi:` to the
`exploit_public_app` rule and both sensors get it from one edit. That is the
argument for this whole week in one line.

**Percent-encoding** is not a rule problem — no pattern list fixes it. It is
a *normalization* problem: the matcher must see the decoded request before
comparing. Fixed in the field-extraction path, once, applied to both the
compiled labctl table and the `soc_core` evaluator.

Normalization is deliberately conservative: decode once, not repeatedly.
Recursive decoding is its own vulnerability class — it invents attacks that
were never sent, because `%2525` becomes `%` and then matches a rule the
original request would never have triggered. One pass, and both the raw and
decoded forms are searched.

---

## 5. Proving detection quality

Sigma has no standard test format. This project uses a sidecar convention
inside the custom `x-soc-platform` block:

```yaml
x-soc-platform:
  tests:
    positive:
      - "GET /?id=1 UNION SELECT 1,2,3"
      - "GET /?id=1%27%20OR%20%271%27=%271"   # the encoding gap, pinned
    negative:
      - "GET /products?category=unionized-labor"
      - "POST /api/reunion"
```

CI asserts three things:

1. Every rule fires on every one of its positives.
2. No rule fires on any of its negatives.
3. Every rule *has* both, with a minimum count. A rule with no negatives is
   untested against false positives, which is the failure mode that actually
   gets detection engineers into trouble.

The negatives matter more than the positives. `UNION` as a bare substring
matches `unionized`, `reunion`, and `communion` — writing the negative
vectors is what forces you to notice.

Plus `soc-sigma coverage`, reporting rule count and event count per ATT&CK
technique, and flagging techniques in the taxonomy with no rule behind them.

---

## 6. Also this week — the three carried-forward defects

| Defect | Fix |
|---|---|
| A 6-second run produces one 60s timeline bucket | Auto-select bucket size from the query window |
| `/api/event/<uid>` scans the last 1000 events | Query by uid on the primary key |
| No link between per-sensor dashboards and the unified view | Cross-links both directions |

---

## 7. Day-by-day

| Day | Work | Done when |
|---|---|---|
| **1** | `soc_core/detect/sigma.py` — rule model, loader, validation, condition parser | A rule round-trips and a malformed one is rejected with a useful message |
| **2** | `evaluate.py` — evaluator + OCSF→Sigma field mapping + normalization | Rules fire correctly against stored OCSF events |
| **3** | Author the 13 rules; all 34 legacy names mapped; test vectors written | `soc-sigma test` green, `soc-sigma validate` clean |
| **4** | Both compiler backends; regenerate `rules.json`; wire labctl | Compiled `rules.json` is equivalent to the shipped one, plus JNDI |
| **5** | `soc-sigma coverage`, dashboard defects, delete the gap tests, recap | Full suites green in all three repos |

Day 3 is the one that will overrun. Writing honest negative vectors is slower
than writing rules, and that is the point.

---

## 8. Exit criteria

- [ ] `soc-sigma validate` — every rule parses, is ATT&CK-tagged, has an
      attack class the taxonomy knows
- [ ] `soc-sigma test` — every rule fires on all positives, none on any
      negative, every rule has both
- [ ] `soc-sigma compile --target ips` reproduces all 34 legacy rule names
- [ ] Compiled labctl table detects Log4Shell **and** percent-encoded SQLi
- [ ] Both `test_known_gap_*` tests deleted, because both gaps are closed
- [ ] `soc-sigma backtest` over the 333-event real corpus, no regressions
- [ ] Neither sensor gains a runtime dependency on `soc_core` or on Sigma

---

## 9. Explicitly NOT this week

- Suricata / Zeek telemetry
- SOAR (Shuffle), case management (TheHive)
- OpenSearch behind the query interface
- Enrichment (AbuseIPDB / GreyNoise)
- Git submodules — still blocked on the sensor changes landing upstream

---

### References

- [Sigma specification](https://github.com/SigmaHQ/sigma-specification)
- [SigmaHQ rules](https://github.com/SigmaHQ/sigma) — for taxonomy field names
- [pySigma](https://github.com/SigmaHQ/pySigma) — the reference backend model
- [MITRE ATT&CK](https://attack.mitre.org/) v17.1
