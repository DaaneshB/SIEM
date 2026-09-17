# Week 4 — Native Data Plane

**Goal:** move collection and matching into a Rust binary, keep Python where
Rust would buy nothing, and prove the two agree.

> **Build status:** the Rust crate in `socd/` was written in an environment
> with no Rust toolchain (`rustup.rs` unreachable), so it has **never been
> compiled**. Everything on the Python side of this week's work is tested and
> green. Treat `socd/` as a reviewed first draft that needs
> `cargo build && cargo test` and an iteration pass. The parity harness and CI
> are already wired to exercise it the moment the binary exists — see §7.
>
> This is called out here, in `socd/README.md`, and in `RECAP.md` rather than
> buried, because a portfolio repo claiming Rust that has never built is worse
> than one that doesn't claim it.
>
> Python side: **196 passed, 8 skipped** (the skips are the parity tests).

---

## 0. Why Rust, and where

"Rewrite it in Rust" is usually a way to spend three weeks and end up with
less project. The honest version of the question is *which component has a
performance property worth paying for*, and the answer is not the dashboard.

| Component | Hot path? | Rust worth it? |
|---|---|---|
| Log collection + matching | Yes — every line, every rule | **Yes.** Measurable, and collectors are a Rust domain (Vector, Fluent Bit plugins) |
| Sigma compilation | No — runs on rule edits | No. Runs in 200ms, in CI |
| Dashboard / API | No — bounded by SQLite and the browser | No. Rewriting Flask in Rust for speed is indefensible |
| Store schema, taxonomy | No — declarative | No |

So: **`socd`** — a Rust binary that tails logs, accepts pushed events,
evaluates compiled rules, and writes OCSF to the store. Python keeps the rule
tooling, the compilers, the mappers and the dashboard.

Being able to explain *that table* is the point. "I chose Rust for the data
plane and kept Python for the control plane, and here are the numbers that
justify the split" is a materially better interview answer than "I rewrote it
in Rust."

### Rejected alternatives

**Rewrite all of `soc_core`.** Three to four weeks, and most of it would be
translating declarative code into a language that makes declarative code
harder to read. The dashboard would get slower to develop and no faster to
use.

**Rewrite the IPS packet path instead.** Genuinely the biggest speedup
available and the thing that would back the 10k pps claim directly — but it
needs libpcap bindings and root, it lives in a different repo, and it is the
hardest part of this system to test. It goes on the roadmap as its own week,
now that `socd` proves the pattern.

**Delete the Python collector.** Rejected in favour of keeping both plus
parity tests. See §3.

---

## 1. Architecture after this week

```
    IPS ────┐                                    ┌──► rulepack.json ──┐
            │ push (NDJSON/TCP)                  │   (compiled Sigma) │
  labctl ───┤                                    │                    ▼
            │         ┌──────────────────────────┴───┐        ┌───────────────┐
  log files ┴────tail─►         socd  (Rust)         │        │ aho-corasick  │
                      │  listen · tail · match · emit│◄───────┤   matcher     │
                      └──────────────┬───────────────┘        └───────────────┘
                                     │ OCSF
                                     ▼
                          soc_events.db  (SQLite)
                                     │
                    ┌────────────────┴────────────────┐
                    ▼                                 ▼
          soc-dashboard (Python)            soc-sigma (Python)
          soc-ingest    (Python)            rules/*.yml
```

Two frozen contracts sit between the languages, and **both were built and
tested in Python first**:

1. **`rulepack.json`** — a versioned compiled rule format, emitted by
   `soc-sigma compile --target socd`.
2. **The ingest protocol** — line-delimited JSON over localhost TCP.

Writing the Rust against contracts that already have tests is the only sane
order. It also means the protocol and rule pack are useful immediately, before
`socd` compiles: the Python receiver implements the same protocol, so the
sensors can adopt it today.

---

## 2. Contract 1 — the rule pack

Week 3's decision was *compile, don't interpret*. `socd` is the third backend.

```json
{
  "version": 1,
  "generated_from": "12 Sigma rules",
  "attack_version": "17.1",
  "rules": [
    {
      "id": "5f1a2b30-0001-...",
      "title": "SQL Injection Attempt",
      "attack_class": "sqli",
      "technique_uid": "T1190",
      "tactic_uid": "TA0001",
      "severity_id": 4,
      "ports": [80, 443, 3306, 5432, 8080],
      "keywords": ["union select", "' or '1'='1", "..."],
      "field_selections": [
        {"field": "c-useragent", "op": "contains", "values": ["sqlmap"]}
      ],
      "legacy_names": {"union select": "SQL Injection (Union Based)"}
    }
  ]
}
```

Why a rule pack and not Sigma YAML: the same reason as Week 3. Parsing YAML
and evaluating a condition grammar per line is exactly the work compilation
exists to remove. The pack is flat, pre-lowercased, and shaped so the matcher
can build one Aho-Corasick automaton across *every* rule's keywords and
resolve a hit to a rule in O(1).

`version` is there so a `socd` older than the pack refuses to run rather than
silently mis-parsing it. A collector that half-understands its rule set is the
same failure class as a rule that never fires.

---

## 3. Contract 2 — the ingest protocol

**Line-delimited JSON over TCP on `127.0.0.1:5140`.** One JSON object per
line, no framing header, no handshake.

```
{"kind":"ips_detection","rule":{"name":"...","pattern":"...","ports":[80]},
 "src_ip":"198.51.100.23","dst_port":80,"payload":"GET /?q=1 union select 1",
 "blocked":true,"response_time_s":0.0012,"time_ms":1789...}
```

**Why TCP and not a Unix socket.** Unix sockets are the better fit on Linux
and the obvious choice — but `socd` has to run on the machine this project is
developed on, which is Windows, and Rust's `UnixListener` is Unix-only.
Localhost TCP works identically everywhere and costs a few microseconds that
do not matter at these rates.

**Why NDJSON and not HTTP.** No dependency on either side, trivially
inspectable with `nc`, and a sensor can emit a line and move on without
waiting for a response. The sensors are on the packet path; a blocking
round-trip to the SIEM is precisely the coupling Week 2 refused.

**Why this replaces the Python import hook.** The Week 3 recap put emit-hook
adoption first: 0 of 101 IPS findings were backtestable because the text log
drops the payload. The import hook fixes that but makes the IPS depend on a
Python package — awkward when the collector is a Rust binary, and impossible
if a sensor is ever written in another language. A socket has neither problem.

Degradation is unchanged in spirit: **socket → log-only**. If nothing is
listening, the sensor writes its text log exactly as before and says so once.
A sensor that blocks or crashes because the SIEM is down is a broken sensor,
and that rule has not moved since Week 1.

---

## 4. Keeping both implementations

**Decision:** Python and Rust both stay, and CI asserts they agree.

The parity harness is the artifact worth having. `socd selftest` reads the
rule pack and a vector file, emits its verdict per vector as JSON, and a
Python test diffs that against `soc_core.detect`'s own result for the same
vector. 108 vectors, both languages, byte-comparable.

That is how real rewrites are de-risked, and it converts "the Rust version is
faster" from an assertion into "the Rust version is faster *and* provably
returns the same answers." Deleting the Python would have made the second half
unprovable.

The test skips — loudly — when the `socd` binary is absent, so the suite is
green on a machine with no Rust and lights up the moment one exists.

---

## 5. Rate-based detection

`brute_force` has been flagged `experimental` since Week 3 because it matches
client libraries (`SSH-2.0-libssh`, `hydra`) rather than behaviour. A real
brute-force rule needs a count over a window, which neither the compiled
sensor artefacts nor the stateless Sigma evaluator can express.

Added as a distinct rule kind — a **threshold rule** — evaluated over the
store rather than per line:

```yaml
x-soc-platform:
  kind: threshold
  threshold:
    field: src_ip
    count: 8
    window_seconds: 60
    scope: {attack_class: brute_force}
```

Deliberately *not* implemented as an extra field on keyword rules. A threshold
rule is a different thing: it fires on an aggregate, it can only run where
state lives, and it cannot be compiled to a stateless matcher. Conflating the
two would put a field on 11 rules that can never work in 9 of them.

This is the shape Sigma's own correlation extension takes, which is noted in
the roadmap as the thing to converge on once this is working.

---

## 6. A benign corpus

Week 3's headline finding was that the inherited patterns fired on six of nine
ordinary requests, and that nobody had noticed because the simulators only
generate attacks. A detection suite made only of attacks measures recall and
says nothing about precision.

`tools/benign_traffic_generator.py` emits realistic non-hostile traffic:
static assets, API calls, OAuth redirects, search queries with apostrophes,
documentation URLs containing `union`, `system(`, `onload`, product catalogues
with `credit-unions` in the path. Every line is something a real site serves.

Then `soc-sigma falsepositives --corpus benign.log` reports a rate. The number
only means anything because the corpus was written to be adversarial *toward
the rules* while staying genuinely benign — which is the hard part, and the
reason this is a generator with intent rather than random noise.

---

## 7. CI

`.github/workflows/ci.yml`, four jobs:

| Job | Asserts |
|---|---|
| `rules` | `soc-sigma validate` + `test`, and that committed compiled artefacts match a fresh compile — a rule edit and its outputs can never diverge in a commit |
| `python` | all three suites (`soc-platform`, `IPS`, `CLI_lab`), the latter two with `soc_core` uninstalled |
| `rust` | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo build --release` |
| `parity` | builds `socd`, then runs the parity suite with the binary present |

The `rules` drift check is the one that makes "detection-as-code pipeline"
literal rather than aspirational.

---

## 8. Day-by-day

| Day | Work |
|---|---|
| **1** | Rule pack backend + tests. Freeze the format. |
| **2** | Ingest protocol: spec, Python reference receiver, sensor clients, degradation tests. |
| **3** | Threshold rules + benign corpus + false-positive report. |
| **4** | Write `socd`: rulepack, matcher, store, listener, tailer, selftest, bench. |
| **5** | Parity harness, CI, benchmark, recap. |

Day 4 is the one that will overrun, and in this environment it did not
complete — see the build-status note at the top.

---

## 9. Exit criteria

- [x] `soc-sigma compile --target socd` emits a versioned rule pack
- [x] Ingest protocol specified, with a tested Python reference receiver
- [x] Both sensors push over the socket and degrade to log-only
- [x] Threshold rules implemented; `brute_force` off `experimental`
- [x] Benign corpus generator + false-positive rate reported
- [x] Parity harness written, skipping cleanly without the binary
- [x] CI covering rules, Python, Rust, parity
- [ ] **`cargo test` green** — blocked on a toolchain, not on design
- [ ] **Published throughput comparison** — needs the binary

The last two are the honest gap. Everything above them is verified.

---

## 10. Explicitly NOT this week

- The IPS packet path in Rust (its own week, once `socd` is proven)
- Suricata backend
- Splunk / Elastic backends via pySigma — highest-value *résumé* item, but it
  is a compiler target, not a data-plane concern, and mixing it into a Rust
  week would muddle both
- SOAR, OpenSearch, enrichment

---

### References

- [aho-corasick crate](https://docs.rs/aho-corasick) — same algorithm the Python IPS uses
- [rusqlite](https://docs.rs/rusqlite)
- [criterion.rs](https://bheisler.github.io/criterion.rs/book/)
- [Vector](https://vector.dev/) — the reference for what a Rust collector looks like
- [Sigma correlations](https://github.com/SigmaHQ/sigma-specification) — where threshold rules should converge
