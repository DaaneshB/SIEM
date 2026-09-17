# Modified sensor repos — Week 2

Full copies of `DaaneshB/IPS` and `DaaneshB/CLI_lab` with the optional SIEM
emit hook adopted. Diff these against your working copies before applying;
they were cloned from `main` at the start of Week 2.

## What changed

### `IPS/`

| File | Change |
|---|---|
| `Handling/siem.py` | **new** — the guarded hook |
| `Handling/sniffer.py` | 3-line import + emit calls in `_process_packet` |
| `tests/test_siem_hook.py` | **new** — 6 tests proving the IPS survives without `soc_core` |

Nothing else. No change to `matcher.py`, `post_detection.py`, `config.py`, or
`rules.json`. The text log is written exactly as before — it remains the
forensic artifact, and soc-platform can still ingest it from the outside if
the hook is disabled.

### `CLI_lab/`

| File | Change |
|---|---|
| `labctl/siem.py` | **new** — the guarded hook |
| `labctl/telemetry.py` | 1-line import + emit call inside `follow()` |
| `tests/test_siem_hook.py` | **new** — 6 tests, same contract |

The core CLI stays `pyyaml`-only. `soc_core` is never imported unless it's
installed.

## The integration contract

```python
try:
    from soc_core.emit import emit_ips_detection
    _emit_fn = emit_ips_detection
except ImportError:
    _emit_fn = None
```

Three properties, each with a test:

1. **The sensor runs identically without `soc_core`.** Import failure is
   caught, the hook becomes a no-op.
2. **A failing SIEM degrades the SIEM, not the sensor.** Emit errors are
   swallowed and warned about *once* — a storage outage must not become a log
   flood of one line per packet.
3. **A failed import is retried zero times.** Resolved once, cached.

Kill switches: `IPS_SIEM_EMIT=0`, `LABCTL_SIEM_EMIT=0`.

## Why hook these specific call sites

**IPS — `_process_packet`, after the block decision.** This is the only place
that holds the matched rule *and* the payload at the same moment. The text log
records only `rule["name"]`, so the pattern that fired and the payload never
reach the SIEM through the file path — and both are what an analyst needs to
judge a false positive.

The emit carries the block **decision**, not the firewall result, because
`block_ip()` is asynchronous and the outcome isn't known yet. A failed block
still surfaces: `post_detection` logs it as `ERROR`, which
`soc_core.mappers.ops` turns into a `block_failure` on the sensor-health
panel.

Note `will_block` is evaluated once and reused. `threshold_tracker.should_block()`
advances the sliding window, so calling it a second time for the SIEM would
double-count the hit and trip the threshold early. That's the kind of bug that
only shows up under load.

**labctl — `follow()`, not `annotate()`.** `annotate()` is also on the
dashboard's per-request read path, so hooking it there would re-emit the
entire access log on every page refresh. `follow()` is the one place a line is
seen exactly once, as it arrives. There's a test for this.

`follow()` also passes the access log's **own timestamp** rather than wall
clock, because `soc_core` derives event identity partly from time — so
replaying a rotated log reproduces the same ids and the store stays idempotent.

## Running with the hook live

```bash
pip install -e /path/to/soc-platform          # makes soc_core importable
export SOC_STORE_PATH=/path/to/soc_events.db  # both sensors, one store

cd IPS      && sudo -E python -m Handling.sniffer
cd CLI_lab  && LABCTL_ACCESS_LOG=... python -m dashboard.app
```

Or without the hook, ingesting the log files from outside — no changes to
either repo needed at all:

```bash
soc-ingest tail --source ips    --path IPS/ips_events.log
soc-ingest tail --source labctl --path "$LABCTL_ACCESS_LOG" --target juice-shop
```

## Verification

```bash
cd IPS     && IPS_SIEM_EMIT=0    pytest    # 72 passed
cd CLI_lab && LABCTL_SIEM_EMIT=0 pytest    # 70 passed
```

Both suites also pass with the hook enabled and `soc_core` installed.

---

# Week 3 — generated signatures

Both sensors now get their signature sets from the soc-platform Sigma rules
(`rules/*.yml`). Neither runs a YAML interpreter; both consume a compiled
artefact.

## Additional changes

### `IPS/`

| File | Change |
|---|---|
| `Configurations/rules.json` | **regenerated** — 34 hand-written entries → 93 compiled patterns |
| `dashboard/static/index.html` | link out to the unified view at :5100 |

All 34 original rule names are preserved. They are written into every line of
`ips_events.log`, and the SIEM's taxonomy aliases key off those exact strings,
so renaming would break re-ingest of every historical log file. New patterns
get generated names of the form `<Rule Title> [n]`, which the taxonomy also
resolves.

Nothing in the matcher changed. `PatternMatcher` still builds one
Aho-Corasick automaton from literal patterns scoped by port — the file it
reads is just generated now instead of hand-edited.

### `CLI_lab/`

| File | Change |
|---|---|
| `labctl/generated_signatures.py` | **new, generated** — `SIGNATURES`, `SCANNER_UAS`, `ATTACK_CLASSES` |
| `labctl/telemetry.py` | imports the generated table with a literal fallback; `classify()` now normalizes before matching |
| `tests/test_telemetry.py` | updated for the new labels, plus regression tests for both closed gaps |
| `dashboard/static/index.html` | link out to the unified view |

labctl's labels are **not** preserved across the migration, unlike the IPS's.
The asymmetry is deliberate: labctl's labels are computed at read time from
the target's access log and never persisted anywhere, so there is no history
to break. The IPS's are in every log line.

The generated module has **no imports**. labctl must run standalone, and a
generated file that pulled in `soc_core` would break that. If the module is
absent — fresh clone, no soc-platform checkout — `telemetry.py` falls back to
the original hand-written table and reports `SIGNATURES_SOURCE == "builtin"`.

## Regenerating

```bash
cd soc-platform
soc-sigma validate && soc-sigma test          # never ship an unvalidated rule set
soc-sigma compile --target ips    --out ../IPS/Configurations/rules.json
soc-sigma compile --target labctl --out ../CLI_lab/labctl/generated_signatures.py
```

Both are idempotent — recompiling without a rule change reports `unchanged`
and writes nothing, so this is safe to run in a pre-commit hook.

## What changed in detection behaviour

**Two gaps closed.** labctl now detects Log4Shell (it had no JNDI signature at
all) and percent-encoded payloads (it matched the raw path, so sqlmap's
`1%27%20OR%20%271%27=%271` sailed straight through). The first was a rule
change; the second was a normalization change, and no pattern list would have
fixed it.

**Three patterns tightened**, because they fired on ordinary traffic:

| Pattern | Fired on | Replaced with |
|---|---|---|
| `UNION` | `/api/credit-unions`, `/church/communion-times` | `union select`, `union all select`, `union%20select` |
| `password=` | every login form POST | `jdbc:`, `mongodb://`, `Data Source=`, `;password=` |
| `=http://` | every OAuth `redirect_uri` | `page=http`, `file=http`, `include=http`, … |

All three are pinned as negative test vectors, so they cannot come back.

## Verification

```bash
cd IPS     && IPS_SIEM_EMIT=0    pytest    # 72 passed
cd CLI_lab && LABCTL_SIEM_EMIT=0 pytest    # 73 passed
```

Both suites pass with `soc_core` uninstalled and with the generated modules
absent.

---

# Week 4 — socket transport

Both sensors now push structured events to the collector over a socket, in
preference to the Python import hook.

## Additional changes

### `IPS/`

| File | Change |
|---|---|
| `Handling/siem.py` | socket transport added, tried before the import hook; `transport()` reports which path is live |
| `tests/test_siem_hook.py` | 4 new tests: socket preferred, fallback, no `soc_core` import in the client, payload bound |
| `Configurations/rules.json` | regenerated — `path_traversal` tightened (see below) |

### `CLI_lab/`

| File | Change |
|---|---|
| `labctl/siem.py` | same socket transport; `emit_request` keeps the legacy `target=` keyword |
| `tests/test_siem_hook.py` | 2 new tests |
| `labctl/generated_signatures.py` | regenerated |

## Why a socket replaces the import hook

The hook works, and Week 3 measured why it matters: **0 of 101** IPS findings
were backtestable through the text-log path, because the log line records
which rule fired and not what it fired on.

But the hook makes a sensor depend on a Python package. The production
collector (`socd`) is Rust, so an import hook cannot reach it at all — and a
sensor written in any other language could never use it. A socket has neither
problem.

Transport order is **socket → import hook → log-only**. The last step is the
original behaviour, so a sensor with nothing listening and no `soc_core`
installed behaves exactly as it did in Week 1.

```
SOC_INGEST_HOST=127.0.0.1    # where the collector listens
SOC_INGEST_PORT=5140
IPS_SIEM_EMIT=0              # kill switch, unchanged
LABCTL_SIEM_EMIT=0
```

## Two things worth knowing about the implementation

**The socket client does not import `soc_core`.** It is ~30 duplicated lines
of stdlib socket code in each sensor. Importing the client from `soc_core`
would make the socket path — the one that exists to remove a Python
dependency — depend on Python `soc_core` being installed. There is a test
asserting no `soc_core` import appears in the client.

**The endpoint is read at resolve time, not import time.** The first version
read the env vars at module import, which froze them before anything could
configure the address — including the operator, not just the tests.

## Delivery guarantee, stated honestly

At-most-once, with a small bounded loss on collector restart. There is no ack,
so `sendall` into a socket the peer has already closed succeeds locally and the
RST arrives some round-trips later. The client checks for a dead peer before
each send and reconnects, but **measured, a restart costs two messages** before
delivery resumes — not one, which is what the code looks like it should do.
The honest number came from running it.

Closing that gap needs an ack, and an ack would make the sensor's throughput
depend on the collector's, which is the coupling this protocol exists to avoid.
The sensor still writes its text log, so a restart costs the real-time copy of
two events, never the forensic record.

## Rule change: `path_traversal`

The new benign corpus (2000 realistic non-hostile requests) immediately found
that the bare `../` pattern fires on `/assets/../assets/app.js` — a URL that
misconfigured front-ends genuinely emit. 21 hits in 2000 requests, 1.05%.

Tightened to require **two or more** segments (`../../`, `..%2f..%2f`, and
Windows/encoded variants). A single segment that resolves back inside the root
is not traversal; escaping the root requires repetition. All positive vectors
still fire, and the false-positive rate over the corpus went to **0.00%**.

## Verification

```bash
cd IPS     && IPS_SIEM_EMIT=0    pytest    # 76 passed
cd CLI_lab && LABCTL_SIEM_EMIT=0 pytest    # 75 passed
```

Both pass with `soc_core` uninstalled, with the generated signature module
absent, and with nothing listening on the ingest port.
