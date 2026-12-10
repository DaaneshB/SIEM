# Runbook

Every command, in order, from a fresh clone to the whole platform running.
Windows/PowerShell first, since that is where this is developed; the POSIX
equivalent is in brackets where it differs.

Everything here was run and verified except the three items marked
**UNVERIFIED** — those are the PowerShell scripts and the Rust build, neither
of which can execute in the environment the rest was checked in.

---

## 0. Prerequisites

| | Needed for | Check |
|---|---|---|
| Python 3.10+ | everything | `py -3 --version` |
| Rust (rustup) | `socd` only | `cargo --version` |
| MSVC C++ build tools | `socd` only — `rusqlite` compiles SQLite from C | `link.exe` on PATH |
| [Npcap](https://npcap.com) | live packet capture only | installed |
| Docker Desktop | real lab targets only | `docker ps` |

Nothing except live capture needs Administrator. Nothing except the lab
targets needs Docker.

**If `cargo` is not recognised:** rustup adds `%USERPROFILE%\.cargo\bin` to
PATH at install time and an already-open shell keeps the PATH it started
with. Open a new window, or patch this one:

```powershell
$env:Path += ";$env:USERPROFILE\.cargo\bin"
cargo --version
```

---

## 1. Install (once, ~2 min)

```powershell
cd C:\Users\daane\OneDrive\Desktop\SIEM_Proj
.\scripts\setup-venvs.ps1          # UNVERIFIED on PowerShell
```

[`./scripts/setup-venvs.sh`]

Three virtual environments, one per project, at `<project>\.venv`. Separate
rather than shared: a dependency one repo forgets to declare must not be
satisfied by a neighbour's install. Idempotent — re-run after changing a
dependency list. `-Recreate` rebuilds from scratch, `-Test` also runs each
suite.

Ends with:

```
project    status           python
siem       ready            3.1x.x
ips        ready            3.1x.x
cli_lab    ready            3.1x.x
```

Each project installs editable, so entry points work from any directory.

## 2. Verify each project stands alone

```powershell
.\.venv\Scripts\python.exe -m pytest -q                         # 451 passed, 8 skipped
cd IPS;     .\.venv\Scripts\python.exe -m pytest -q; cd ..      # 111 passed
cd CLI_lab; .\.venv\Scripts\python.exe -m pytest -q; cd ..      #  84 passed
```

Use **each project's own** interpreter. Running one project's suite with
another's venv mostly works by accident and fails confusingly where it
doesn't.

The 8 skips are the `socd` parity tests, and they stay skipped until step 3.

## 3. Build `socd` (Rust) — **UNVERIFIED, never compiled**

```powershell
cd socd
cargo build --release
cd ..
.\.venv\Scripts\python.exe -m pytest -q tests\test_parity.py    # 7 skips -> 7 runs
```

2,700 lines that have never been through a compiler, so expect real errors
on the first pass. `link.exe not found` is the missing MSVC C++ workload, not
a Rust problem — install "Desktop development with C++" from the Visual
Studio Build Tools installer.

This is the only unverifiable claim left in the README: until it builds, the
Rust collector is unproven code.

## 4. Run the whole platform

```powershell
.\scripts\run-stack.ps1 -Fresh                                  # UNVERIFIED on PowerShell
```

[`./scripts/run-stack.sh --fresh`]

Six processes, in an order that matters:

| | Process | Role |
|---|---|---|
| 1 | `soc-ingest listen` | collector, TCP 5140, writes the event store |
| 2 | `soc-ingest backfill` | the bundled samples, so the dashboard opens with history |
| 3 | `soc-dashboard` | HTTP 5100 |
| 4 | `labctl watch` | CLI_lab's live push into the collector |
| 5 | `soc-ingest tail` | the IPS log into the store |
| 6 | two simulators | one per sensor |

The collector is first because the sensors push fire-and-forget: anything
emitted before the socket binds is gone, with no error anywhere. Both
simulators get the same seed deliberately — they draw source addresses from
one pool, so some land on **both** sensors, which is what the correlation
view exists to find.

Step 5 of the script polls the dashboard itself and prints
`/api/stats -> 200 OK`, or says plainly that it is not listening. All child
output stays in this console.

Then: **<http://127.0.0.1:5100>**. `Ctrl+C` stops everything.

Flags: `-Rate 25` events/second per sensor, `-NoTraffic` for collector and
dashboard only, `-Fresh` clears the store first.

### Verify from the console instead of the browser

```powershell
Invoke-WebRequest http://127.0.0.1:5100/api/stats -UseBasicParsing |
    Select-Object -Expand Content
```

### If the dashboard will not answer

```powershell
Test-Path .\.venv\Scripts\python.exe, .\IPS\.venv\Scripts\python.exe, .\CLI_lab\.venv\Scripts\python.exe
Test-NetConnection 127.0.0.1 -Port 5100 -InformationLevel Quiet
.\.venv\Scripts\python.exe -m soc_core.dashboard     # run it alone, read the error
Get-NetTCPConnection -LocalPort 5100 | Select-Object OwningProcess
$env:SOC_DASHBOARD_PORT = 5101                       # if something else owns it
```

## 5. Real Docker targets instead of simulated traffic

```powershell
.\scripts\run-stack.ps1 -NoTraffic
cd CLI_lab
.\.venv\Scripts\labctl.exe list
.\.venv\Scripts\labctl.exe up juice-shop         # loopback-bound by default
.\.venv\Scripts\labctl.exe status                # shows the real binding
.\.venv\Scripts\labctl.exe down --all
```

`up` binds to 127.0.0.1. `--expose` publishes on all interfaces and warns
first — these are deliberately vulnerable services.

## 6. Live packet capture — needs Npcap **and Administrator**

Read this before the first run: in `block` mode a detection installs a real
firewall rule, and on Windows that rule **persists across reboots**. A false
positive on your gateway or DNS resolver takes the machine off the network
and keeps it there.

```powershell
# a. which interfaces exist
cd IPS
.\.venv\Scripts\python.exe -c "from scapy.all import get_windows_if_list; [print(i['name']) for i in get_windows_if_list()]"

# b. ELEVATED prompt. Alert mode first — detects and logs, installs nothing.
$env:IPS_MODE = "alert"
$env:IPS_ALLOWED_IPS = "<your gateway>,<your DNS>"
$env:IPS_INTERFACE = "Ethernet"          # whatever (a) printed
ips-sniffer
```

`IPS_INTERFACE` defaults to a loopback adapter, which is safe and is where
the lab targets listen. Loopback is always allowlisted. `block` mode on a
non-loopback interface refuses to start without `IPS_CONFIRM_BLOCK=1`.

Sit in `alert` and watch what it *would* have blocked. Only then:

```powershell
$env:IPS_MODE = "block"
$env:IPS_CONFIRM_BLOCK = "1"
ips-sniffer
```

To see the full live chain reach the SIEM, start `run-stack.ps1 -NoTraffic`
first so the collector is listening on 5140.

## 7. Read the results

```powershell
.\.venv\Scripts\python.exe -m soc_core.ingest stats
.\.venv\Scripts\python.exe -m soc_core.ingest correlate     # the payoff
.\.venv\Scripts\python.exe -m soc_core.ingest health
```

`correlate` is the thing neither sensor can do alone: source addresses seen
by the network sensor *and* the application log inside the same window.

## 8. Clean up after a live run

```powershell
cd IPS
ips-unblock --list              # what this IPS has blocked
ips-unblock --all               # remove every rule it installed
ips-unblock --all --dry-run     # print the commands only
```

Rules are read back from the firewall, not from process memory, because they
outlive the process that installed them.

## 9. Before pushing

```powershell
.\.venv\Scripts\python.exe scripts\preflight.py
```

Eight checks: authorship over the working tree and full history, commit and
tag messages, author/committer identity, artefact hygiene, compiled-artefact
drift, the test suite, the rule set. Exit 0 pass, 1 fail, 2 could-not-run —
"I could not check" never reads as "nothing is wrong".

For the sensor repos, whose history carries two of DB's own addresses and
web-UI commits:

```powershell
.\.venv\Scripts\python.exe scripts\preflight.py --repo IPS --quick `
    --allow-forge-committer `
    --email "daaneshbogale@gmail.com,156383131+DaaneshB@users.noreply.github.com" `
    --name "Daanesh Bogale"
```

## 10. Benchmarks

```powershell
.\.venv\Scripts\python.exe tools\bench_store.py          # BENCH_N=200000 for a bigger run
cd IPS; .\.venv\Scripts\python.exe tools\benchmark_matcher.py
```

---

## Ports and environment

| Port | What |
|---|---|
| 5100 | unified SIEM dashboard |
| 5140 | collector, sensors push here (loopback only) |
| 3000 / 8080 | lab targets, loopback unless `--expose` |

| Variable | Default | Notes |
|---|---|---|
| `SOC_STORE_PATH` | `soc_events.db` | event store |
| `SOC_IPS_LOG_TZ` | `local` | **`UTC` for the bundled samples, `local` for live logs.** Set it per command, not globally — the wrong one shifts every event by your UTC offset and reports a live sensor as stale |
| `SOC_INGEST_PORT` | `5140` | collector |
| `SOC_DASHBOARD_PORT` | `5100` | dashboard |
| `IPS_MODE` | `block` | `alert` or `block`; refuses anything else |
| `IPS_INTERFACE` | loopback adapter | auto-detected per platform |
| `IPS_ALLOWED_IPS` | — | comma-separated; loopback always included |
| `IPS_CONFIRM_BLOCK` | — | `1` to allow blocking on a live adapter |
| `LABCTL_ACCESS_LOG` | bundled | point `watch` and the simulator at one path |
