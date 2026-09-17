# socd — the Rust data plane

Tails logs, accepts pushed events, matches compiled Sigma, writes OCSF.

> ## ⚠ Build status: unverified
>
> **This crate has never been compiled.** It was written in an environment with
> no Rust toolchain (`rustup.rs` was unreachable), so it has not been through
> `cargo build`, `cargo test`, or `clippy`.
>
> Treat it as a reviewed first draft. Expect to fix compile errors — borrow
> checker, trait bounds, a wrong crate API version — before the tests run. The
> *design* is settled and the contracts it implements are tested on the Python
> side; the *code* is not proven.
>
> ```bash
> cd socd
> cargo build          # expect to iterate here
> cargo test
> cargo clippy -- -D warnings
> cargo fmt
> ```
>
> The parity harness and CI are already wired to exercise it the moment the
> binary exists — `pytest tests/test_parity.py` skips today and lights up then.
>
> This is at the top rather than in a footnote because a portfolio repo
> claiming Rust that has never built is worse than one that doesn't claim it.

---

## Why Rust here and nowhere else

| Component | Hot path? | Rust? |
|---|---|---|
| Log collection + matching | every line, every rule | **yes** |
| Sigma compilation | on rule edits, in CI | no — runs in 200 ms |
| Dashboard / API | bounded by SQLite and the browser | no |
| Taxonomy, schema | declarative | no |

So `socd` owns collection and matching; Python keeps the rule tooling, the
compilers, the query API and the dashboard. Rewriting a Flask app in Rust for
speed would be indefensible, and saying so is the point — the split is the
engineering decision, not the language.

Python baseline on the same corpus, for comparison once this builds:

```
python -- 12 rules, 95 patterns, 2012 lines
  parse_and_classify      12,225 lines/s
  match_only              12,128 lines/s
  normalize_only       3,567,015 lines/s
```

Measured with `python tools/benchmark_matcher.py`; the Rust half is
`cargo bench`, reading the same corpus.

## Usage

```bash
# rule pack first -- socd never parses Sigma YAML
soc-sigma compile --target socd --out socd/rulepack.json

socd info                                        # what got loaded
socd run --listen 127.0.0.1:5140 \
         --tail labctl=/var/log/nginx/access.log \
         --db soc_events.db
socd tail --source labctl --path access.log
socd selftest --vectors vectors.json             # parity verdicts as JSON
```

## Layout

| Module | Responsibility |
|---|---|
| `rulepack.rs` | load and version-check the compiled pack |
| `matcher.rs` | one Aho-Corasick automaton across every rule's keywords |
| `normalize.rs` | percent-decode once; byte-compatible with Python |
| `ocsf.rs` | event construction, shared enum values, shared uid derivation |
| `store.rs` | SQLite writes, WAL, batch transactions |
| `ingest.rs` | NDJSON/TCP listener |
| `access_log.rs` | hand-written NCSA combined parser |
| `tail.rs` | polling file follower, rotation-safe |
| `selftest.rs` | the Rust half of the parity harness |

## The two contracts it implements

Both were specified **and tested in Python first**, so this is the second
implementation of something that already had a reference. That order was
deliberate: writing Rust against a moving spec would make any disagreement
between the two impossible to attribute.

**`rulepack.json`** — flat, pre-lowercased, one entry per rule with keywords,
field selections, ports, attack class and ATT&CK metadata. The version field
is checked on load and a mismatch is **fatal**: a collector that
half-understands its rule set looks healthy and protects nothing.

**NDJSON over TCP** — `soc_core/ingest/protocol.py` is the spec,
`receiver.py` the reference receiver. At-most-once delivery; a collector
restart costs a measured two messages before delivery resumes. The sensor
still writes its text log, so only the real-time copy is affected.

## Things that must not drift from Python

These are the places where a quiet divergence would corrupt data rather than
just behave differently, each with a test on both sides:

- **`event_uid`** — `sha256(source \0 time_ms \0 raw)[..32]`, NUL separators
  included. Both write to one store; a different uid would break
  `INSERT OR IGNORE` idempotency the first time the collector was swapped, and
  every event would insert twice.
- **`normalize`** — decode once, keep both forms, join with `\n`. Decoding
  recursively would invent detections for attacks never sent.
- **`http_activity_id`** — GET is **3**, POST is **6**. Alphabetical over the
  IANA method registry. Getting it wrong still produces a valid-looking event.
- **Payload truncation** — 512 chars in evidence, matching the Python side.
- **`MatchKind::LeftmostFirst`** — so the two languages agree on *which* rule
  fired, not merely that one did.

## Known follow-ups

- **Split into a lib plus a thin bin.** `benches/matcher.rs` currently reaches
  into `src/` with `#[path]` includes because a bin-only crate has no library
  target to depend on. Cleaner as `socd-core` + `socd`; not worth
  restructuring before the crate had ever compiled.
- **Schema duplication.** `store.rs` carries a bootstrap `CREATE TABLE` so
  `socd` can run before the Python tooling has touched the file. The
  authoritative copy is `soc_core/store/schema.sql`, and the two could drift.
  A build script that reads the `.sql` would remove the copy.
- **Threshold rules.** Their keywords are matched here as candidate
  detections; the rate logic runs in `soc-sigma thresholds`, where the state
  lives. A stateful in-process window is possible and would remove a round
  trip, but correlation state in a collector is its own design problem.
- **`--tail` for the IPS text log.** Only the access-log format is parsed
  natively; IPS log lines still go through `soc-ingest`. The socket path is
  the better answer for that sensor anyway.
