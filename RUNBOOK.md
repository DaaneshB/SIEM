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
| Node 18+ | rebuilding the dashboard UI only | `node --version` |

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

## 3. Build `socd` (Rust)

Compiled and tested for the first time on 2026-12-14 (`cargo test` green,
`tests\test_parity.py` runs instead of skipping). The notes below are from
before that and still apply to a first build on a new machine.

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

The root serves the React dashboard if it has been built, and the original
single-file page otherwise — so a clone without Node still gets a working
dashboard rather than a 404. The old page stays reachable at
**/legacy** either way.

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

## 4b. Dashboard UI

The React UI lives in `dashboard-ui/` and compiles into
`soc_core/dashboard/static/ui/`, which Flask serves at `/`. Neither
`node_modules/` nor the compiled bundle is tracked: the bundle is generated
from the source next to it, and committing it would put every UI change in
the diff twice, once readable and once minified.

```powershell
cd dashboard-ui
npm ci            # package-lock.json is tracked, so this is reproducible
npm run build     # writes ../soc_core/dashboard/static/ui/
```

Restart `soc-dashboard` afterwards — whether a bundle exists is read once at
import, not per request.

**Do not run `npm install` with this folder syncing.** `node_modules` is
~170 packages of small files; OneDrive will try to sync every one. Pause
syncing for the install, or move the workspace out of the synced tree.

### Working on the UI

```powershell
cd dashboard-ui
npm run dev       # Vite on 5173, proxies /api to Flask on 5100
```

Flask must be running for the proxy to have anything to answer. Hot reload
applies to the UI only; an API change still needs the collector restarted.

```powershell
npm run lint          # tsc --noEmit, no emit, just types
npm run preview:mock  # one self-contained HTML file in ../.preview/
```

`preview:mock` compiles the UI against the sample-data shim in
`src/mock.ts` — every address in it is RFC 5737 documentation space — so the
layout can be reviewed with no collector, no store and no data. The shim is
gated on a build-time flag and is absent from `npm run build` output.

### The nine views

| Group | View | Reads |
|---|---|---|
| Monitor | Overview | `/api/stats` |
| Monitor | Threat map | `/api/stats` (`geo` block) |
| Monitor | Live feed | `/api/stream` (SSE), seeded from `/api/events` |
| Detect | ATT&CK matrix | `/api/attack-matrix` |
| Detect | Detections | `/api/events` filtered to alerts |
| Investigate | Correlation | `/api/correlations` |
| Investigate | Event explorer | `/api/events`, `/api/event/<uid>`, `/api/filters` |
| Operate | Sensor health | `/api/health` |
| Operate | Honeypot | `/api/stats` and `/api/events`, `source=honeypot` |

The threat map draws nothing without a GeoLite2 database — see
*Geolocation* below. That is deliberate: an empty map is honest, and
plotting unlocatable addresses at a default coordinate is how dashboards
end up with a marker in the Gulf of Guinea. Addresses with no location
(documentation, loopback, private) are counted and listed beside the map
rather than dropped, so the map is never quietly narrower than the data.

---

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

Docker Desktop must be running first, or `labctl` reports that it cannot
reach the daemon:

```powershell
Start-Process "C:\Program Files\Docker\Docker\Docker Desktop.exe"
$deadline = (Get-Date).AddMinutes(3)
do {
  docker ps *>$null
  if ($LASTEXITCODE -eq 0) { "engine ready"; break }
  Start-Sleep 3
} while ((Get-Date) -lt $deadline)
```

### Getting real traffic out of a target — `labctl attack`

`labctl up` starts a container and nothing else. The only writer of
`lab-access.log` is the synthetic traffic simulator, so **a running Docker
target feeds the SIEM nothing at all** — `labctl watch` tails a file that
only the simulator writes, and reports zero however hard the target is
driven. The dashboard filled up anyway, from the simulator, which is why
this went unnoticed.

`labctl attack` closes the packet half: real requests over loopback, which
the IPS captures.

```powershell
.\.venv\Scripts\labctl.exe attack juice-shop --list       # payloads, send nothing
.\.venv\Scripts\labctl.exe attack juice-shop              # one pass, 19 requests
.\.venv\Scripts\labctl.exe attack juice-shop --count 200 --delay 0.1
```

The host is **hardcoded to 127.0.0.1** and the port comes from the catalog.
There is no host argument and no override: a traffic generator that can be
aimed is a port scanner, and this one can only reach a service on the
loopback interface of the machine running it.

Each payload carries a pattern from `rules.json`. The rule that fires may be
a different one — the matcher returns whichever pattern ends earliest, so a
traversal URL carrying `id_rsa` trips the `../../` rule first. Both are true
positives.

Full chain, three windows:

```powershell
# 1  stack
.\scripts\run-stack.ps1 -NoTraffic

# 2  IPS, ELEVATED
cd IPS; $env:IPS_MODE="alert"; $env:IPS_EXTRA_PORTS="3000"
.\.venv\Scripts\ips-sniffer.exe

# 3  traffic
cd CLI_lab; .\.venv\Scripts\labctl.exe up juice-shop
.\.venv\Scripts\labctl.exe attack juice-shop --count 100
```

Window 2's heartbeat should stop saying `nothing seen yet`. Detections land
in `ips_events.log`, which `soc-ingest tail` is already feeding into the
store, so they reach the dashboard.

### Making the IPS see lab traffic — `IPS_EXTRA_PORTS`

**Juice Shop listens on 3000, and no signature covers port 3000.** Without
this setting the IPS captures nothing from it and prints a perfectly normal
summary; the SIEM still fills up, because `labctl watch` reads the access
log independently, so the gap does not look like a failure anywhere.

```powershell
$env:IPS_EXTRA_PORTS = "3000"        # treat 3000 as HTTP
.\.venv\Scripts\ips-sniffer.exe
```

Syntax is `PORT` or `PORT:LIKE_PORT`, comma-separated. A bare port means
`:80`. `IPS_EXTRA_PORTS=5433:5432` would treat a non-default Postgres as
Postgres.

It aliases rather than merely widening the capture filter, because widening
alone does nothing: `find_matches()` gates every rule on
`dst_port in rule["ports"]`, so packets on an unlisted port are captured and
then rejected by all 95 signatures. The alias says whose signatures apply.
Aliasing to a port no signature covers refuses to start rather than
capturing traffic that could never match.

DVWA needs nothing — **8080 and 8443 already have signature coverage.**
Worth stating because the startup banner used to print a hardcoded list of
nine ports that omitted both, so the configuration it described had not been
true for some time.

## 6. Live packet capture — needs Npcap **and Administrator**

Read this before the first run: in `block` mode a detection installs a real
firewall rule, and on Windows that rule **persists across reboots**. A false
positive on your gateway or DNS resolver takes the machine off the network
and keeps it there.

### Getting an elevated shell

Npcap's installer defaults to "Restrict Npcap driver's access to
Administrators only", so capture normally needs elevation.

**An integrated terminal cannot elevate itself.** The VS Code terminal, and
any other embedded shell, inherits the token of the process that spawned it
— there is no way to raise it from inside. `Start-Process -Verb RunAs` there
either does nothing visible or opens a window you never see. Use a real
PowerShell window:

```powershell
Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-Command','cd C:\Users\daane\OneDrive\Desktop\SIEM_Proj\IPS'
```

PowerShell 7: swap `powershell` for `pwsh`. Accept the UAC prompt.

**Check elevation in the NEW window, not the one you launched it from.**
`Start-Process` returns immediately and the launching shell stays
unprivileged, so checking there reports `False` while the new window is
perfectly fine:

```powershell
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
```

`True` means Npcap will let you capture. A filtered-token admin account
shows `BUILTIN\Administrators` as "Group used for deny only" in
`whoami /groups` when unelevated — that is normal, and is not a permissions
problem.

Skip `Activate.ps1` in the elevated window and call the entry point
directly; it is the same binary, and avoids any execution-policy complaint:

```powershell
.\.venv\Scripts\ips-sniffer.exe
```

### Confirming capture works at all

Before blaming the IPS, confirm scapy can capture, in the same window you
intend to run it from:

```powershell
.\.venv\Scripts\python.exe -c "import threading,socket,time; from scapy.all import conf,sniff; n=conf.loopback_name; print('loopback:',repr(n)); threading.Thread(target=lambda: (time.sleep(2), socket.socket().connect_ex(('127.0.0.1',5100))), daemon=True).start(); p=sniff(iface=n,timeout=10); print('captured',len(p),'packets')"
```

A non-zero count means capture works from that shell. Zero, or a permission
error, means either the shell is not elevated or Npcap lacks loopback
support — both are install/privilege problems, not IPS bugs.

`conf.loopback_name` is `\Device\NPF_Loopback` on a current Npcap. It is a
device name, not an adapter, so it does **not** appear in
`get_windows_if_list()` — and `Loopback Pseudo-Interface 1`, which does
appear, cannot be captured on. Binding to that one is what made an early run
exit instantly with zero packets and a clean-looking summary.

```powershell
# a. which interfaces exist
#    conf.ifaces, not get_windows_if_list: scapy.all stopped exporting that
#    name in 2.6, so the old line failed with an ImportError on any current
#    install. conf.ifaces is the documented, cross-platform accessor and
#    prints the description alongside the name, which is what you actually
#    need to recognise an adapter.
cd IPS
.\.venv\Scripts\python.exe -c "from scapy.all import conf; conf.ifaces.show()"

# b. ELEVATED prompt (see above). Alert mode first -- detects and logs,
#    installs nothing.
$env:IPS_MODE = "alert"
$env:IPS_ALLOWED_IPS = "<your gateway>,<your DNS>"
$env:IPS_INTERFACE = "Ethernet"          # whatever (a) printed
ips-sniffer
```

`IPS_INTERFACE` defaults to `conf.loopback_name`, which is safe and is where
the lab targets listen. Loopback is always allowlisted. `block` mode on a
non-loopback interface refuses to start without `IPS_CONFIRM_BLOCK=1`.

### When it captures nothing — `diagnose_capture.py`

Run this before anything else. It generates its own loopback traffic, so it
needs no target and no second window:

```powershell
cd IPS
.\.venv\Scripts\python.exe tools\diagnose_capture.py --port 3000
```

It reports the resolved interface, whether the filter compiles, and then
captures **unfiltered and filtered** over the same traffic. That comparison
is the decisive one:

| Result | Meaning |
|---|---|
| An error in step 3 or 4 | That error is the answer. The capture never started. |
| Nothing even unfiltered | The interface carries no traffic, or the shell is not elevated. |
| Loopback packets, none on your port | The traffic never crosses this interface. A Docker or VM published port may not traverse host loopback at all — serve the port natively with `python -m http.server 3000 --bind 127.0.0.1` as a control. |
| Unfiltered sees the port, filtered does not | The capture filter is excluding everything despite compiling. |

Why this exists: `AsyncSniffer` sets `running = True` as the **first
statement** of its capture thread, before the interface is resolved, before
the socket is opened and before the filter is installed. If the thread then
raises, `running` stays `True` for ever and the only record is
`.exception`. A capture that died in its first millisecond was therefore
indistinguishable from a quiet network — it printed heartbeats, "nothing
seen yet", and a clean shutdown summary for as long as you left it running.

The IPS now reads `.exception`, refuses to start on a filter libpcap
rejects or a loopback adapter that cannot be captured on, and exits
non-zero when capture never ran.

### Stopping it, and knowing it is alive

`Ctrl+C` works. It did not used to: `sniff()` blocks inside libpcap's native
read loop and CPython only runs the SIGINT handler between bytecodes, so on
a quiet interface the interrupt sat queued until a packet happened to arrive
and return the call -- on idle loopback, never. Capture now runs on its own
thread with the main thread waiting in Python. If you meet an older build
that will not quit, `Ctrl+Break` (Fn+B on a laptop) or
`Stop-Process -Name python -Force` from another shell.

A heartbeat prints every 10 seconds whether or not traffic arrived:

```
[2026-12-10 12:44:02.752] [INFO] sniffing -- 1,284 packets, 37/s
[2026-12-10 12:44:12.761] [INFO] sniffing -- 0 packets, 0/s -- nothing seen yet
```

`IPS_HEARTBEAT_SECONDS` changes the interval; `0` turns it off. It carries
the count and rate, not just the word, because a sensor watching a quiet
interface and a sensor that has silently died otherwise produce identical
output -- which is how `timeout: 0` went unnoticed for so long. Queue depth
appears when the workers fall behind.

Sit in `alert` and watch what it *would* have blocked. Only then:

```powershell
$env:IPS_MODE = "block"
$env:IPS_CONFIRM_BLOCK = "1"
ips-sniffer
```

To see the full live chain reach the SIEM, start `run-stack.ps1 -NoTraffic`
first so the collector is listening on 5140.

## 6b. Honeypot on a disposable VPS

Real attackers, real geolocation, nothing of yours on the box.

Prerequisites: a fresh Ubuntu 22.04/24.04 or Debian 12 VPS, root login with
**your SSH key already installed**. The script disables password login and
refuses to run if `/root/.ssh/authorized_keys` is empty, because otherwise
that is a lockout.

```powershell
# from SIEM_Proj on your machine (Windows ships ssh/scp)
ssh-keygen -t ed25519 -f $HOME\.ssh\honeypot_admin      # once
# add honeypot_admin.pub in the provider's panel when creating the VPS,
# or paste it into /root/.ssh/authorized_keys over the provider's console

scp -i $HOME\.ssh\honeypot_admin -r honeypot deploy root@<vps>:/opt/
# Optional, the IPS in front (alert mode): a Linux ipsd built in Docker
docker build -t ipsd -f IPS/ipsd/Dockerfile IPS
docker create --name ipsd-x ipsd; docker cp ipsd-x:/usr/local/bin/ipsd .\ipsd; docker rm ipsd-x
ssh -i $HOME\.ssh\honeypot_admin root@<vps> 'mkdir -p /opt/ipsd'
scp -i $HOME\.ssh\honeypot_admin ipsd IPS/Configurations/rules.json IPS/ipsd/deploy/ipsd.service root@<vps>:/opt/ipsd/
# ADMIN_CIDR: your home address, so only you can reach admin ssh on 2222
ssh -i $HOME\.ssh\honeypot_admin root@<vps> 'ADMIN_CIDR=<your-ip>/32 bash /opt/deploy/honeypot-vps.sh'

# in a NEW window, before closing the first one:
ssh -i $HOME\.ssh\honeypot_admin -p 2222 root@<vps> 'systemctl status honeypot --no-pager'
```

The script moves sshd to 2222 **before** anything binds port 22, so your
admin access and the honeypot's SSH listener never contend, and it stops
before touching port 22 if sshd did not actually move. It handles two traps
of current cloud images: Ubuntu's socket-activated sshd (`ssh.socket`, which
ignores a plain service restart) and a provider's
`sshd_config.d/50-cloud-init.conf` re-enabling passwords (settings now go in
a `00-` drop-in, which sshd reads first). **Reconnect on 2222 before closing
that session** — getting this backwards locks you out of the box.

**Not yet verified on a real VPS.** The script has been syntax-checked and its
pieces exercised in isolation; the first real run is the test.

It then creates an unprivileged user, grants low-port binding via an ambient
capability in the unit rather than running as root,
installs a systemd unit with the kernel restrictions systemd can enforce
(`ProtectSystem=strict`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, a write
path limited to the log directory), opens only the honeypot ports plus admin
ssh, rejects any new outbound connection from the honeypot's service account
(replies to attackers still flow), and sets up rotation so the disk cannot
fill. If `/opt/ipsd/ipsd` is there it installs ipsd in front of the
listeners (alert mode, ipset backend, your `ADMIN_CIDR` and the deploying
session's address allowlisted, log in `/var/log/ipsd`). Last, it creates
`socpull`, a read-only account in the log groups whose keys carry `restrict`:
the pull logs in as that, never as root. It prints the host key fingerprints
at the end: compare them with what your first manual `ssh -p 2222` shows. The
pull itself never prompts; it accepts a new host key on first use.

Then pull from home, the honeypot and the IPS:

```powershell
.\.venv\Scripts\python.exe -m soc_core.ingest pull `
    --host socpull@<vps> --ssh-port 2222 --identity $HOME\.ssh\honeypot_admin `
    --path /var/log/honeypot/honeypot.ndjson
.\.venv\Scripts\python.exe -m soc_core.ingest pull `
    --host socpull@<vps> --ssh-port 2222 --identity $HOME\.ssh\honeypot_admin `
    --source ips
```

The IPS log carries naive local time. `--source ips` reads it as UTC, which
is what cloud images run on; set `SOC_IPS_LOG_TZ` if your VPS is not on UTC
(a `+HH:MM` offset works everywhere; a zone name on Windows needs `tzdata`).

On a schedule (every 5 minutes, while you are logged in):

```powershell
$py   = (Resolve-Path .\.venv\Scripts\python.exe).Path
$pullArgs = "-m soc_core.ingest pull --host socpull@<vps> --ssh-port 2222 " +
        "--identity $HOME\.ssh\honeypot_admin --path /var/log/honeypot/honeypot.ndjson"
$act  = New-ScheduledTaskAction -Execute $py -Argument $pullArgs -WorkingDirectory (Get-Location)
$trig = New-ScheduledTaskTrigger -Once -At (Get-Date) `
        -RepetitionInterval (New-TimeSpan -Minutes 5)
Register-ScheduledTask -TaskName "soc-honeypot-pull" -Action $act -Trigger $trig
```

Byte offsets persist between runs (`--state`), so each pull fetches only
what is new. A pull that fails reports and exits; the next one resumes.

Home initiates every connection. The honeypot holds no credential that
reaches your network and cannot connect inward — which is why this is a pull
and not the tidier-looking push. Keep it that way: no keys on that box, no
tunnel, and do not run the SIEM there.

Run it locally first to see the shape of the data:

```powershell
.\.venv\Scripts\python.exe -m honeypot --host 127.0.0.1 `
    --ports 2222:ssh,2323:telnet,8080:http --log honeypot.ndjson
```

### Geolocation

Country-level, offline, optional. Without a database every public address
reads `unknown` and the map renders an honest empty state rather than
invented dots.

```powershell
pip install geoip2
$env:SOC_GEOIP_DB = "C:\path\to\GeoLite2-Country.mmdb"
```

Download it yourself from MaxMind — it is their data under their licence and
is not redistributed here. Special-purpose ranges (RFC 5737 documentation,
RFC 1918 private, loopback, CGNAT) resolve to a named scope and are never
given coordinates, so the lab range cannot end up plotted at 0,0 in the Gulf
of Guinea.

## 6c. The Rust IPS sensor (`ipsd`) — not yet run on the VPS

`IPS/ipsd` is the Rust rewrite of the IPS, held to the Python sensor by
tests (same settings, log lines, SIEM messages and block decisions). It has
been tested in containers and Linux network namespaces, not on the VPS yet;
the plan's next step is to run it there in alert mode beside the Python
sensor and compare a day of events before trusting it.

```powershell
cd IPS\ipsd
cargo build --release                    # replay only, builds anywhere
cargo test --release
cd ..
.\ipsd\target\release\ipsd replay --pcap eval-out\attack-vectors.pcap --events -
.\ipsd\target\release\ipsd config --dump
```

On the VPS (Linux), live:

```bash
apt install libpcap0.8 iptables ipset conntrack      # build also needs libpcap-dev
cargo build --release --features live
sudo IPS_INTERFACE=eth0 IPS_MODE=alert ./target/release/ipsd run
ipsd list                  # what it blocked
ipsd unblock --all         # undo
```

To run it as a service without root use `IPS/ipsd/deploy/ipsd.service`
(install steps at the top of the file), or the container in
`IPS/ipsd/Dockerfile`. Both start in alert mode with the ipset backend. Set
`IPS_ALLOWED_IPS` to your own address before switching to `IPS_MODE=block`.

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

## 8b. Measuring the detection content honestly

Two corpora, and they answer different questions. Quoting the wrong one
overstates the rule set by roughly five times.

```powershell
# REGRESSION: has a previously fixed false positive come back?
.\.venv\Scripts\python.exe -m soc_core.detect falsepositives --corpus samples\benign.log

# MEASUREMENT: what is the actual false-positive rate?
.\.venv\Scripts\python.exe -m soc_core.detect falsepositives --corpus samples\benign-holdout.log
```

| corpus | lines | distinct paths | agents | rate | what it means |
|---|---|---|---|---|---|
| `benign.log` | 2,000 | 453 | 10 | **0.00%** | Regression only. 27 of the 54 rule negative vectors appear in it verbatim; the rules were tuned until it was clean. |
| `benign-holdout.log` | 1,800 | 104 | 36 | **3.44%** | A measurement. Paths enumerated from documented product and protocol conventions, without reference to any rule. |

The held-out corpus is regenerated by `tools/make_holdout_corpus.py`, which
documents its construction rule: every path is included because a real
product serves it, never because of how it interacts with a rule. That is
why it contains `/hydra/oauth2/auth` (Ory Hydra's real endpoint),
`/img?path=https://cdn.example.com/a.png` (the image-proxy shape) and
`/kb/rotating-AKIA-prefixed-access-keys`. A corpus pruned of everything
inconvenient measures nothing.

**It scored 18.61% the first time it was run.** The rule set had never been
tested against anything it had not been tuned for. What that found, and the
fix:

| pattern | fired on | fix |
|---|---|---|
| `hydra` | `/hydra/oauth2/auth` — Ory Hydra, a production OAuth2 server | `(Hydra)`, the user-agent form |
| `path=http` and 5 siblings | every image proxy and link-preview service | removed; replaced by a shape-based regex rule |
| `AKIA` | security docs *about rotating those keys* | removed; replaced by `AKIA[0-9A-Z]{16}` |
| `masscan` | `/integrations/masscan/webhook` | `masscan/1.` |
| `system(` | `/docs/shell/using-system()-in-c` | operator-qualified: `;system(`, `\|system(` |
| `sleep(` | `/docs/api/reference#sleep(ms)` | operator-qualified: `or sleep(`, `;sleep(` |

**The residual 3.44% is not tuning debt.** It is `<script`, `javascript:`
and `union all select` appearing in search queries and documentation
titles. Substring matching over an unparsed request cannot distinguish a
search *about* an attack from the attack. Removing those keywords would
gut XSS and SQLi detection to improve a number. The fix is field-aware
matching — knowing that a hit inside a `q=` parameter on a search endpoint
is weaker evidence than the same hit in a path — which is a design change,
not a pattern edit.

Two rules now use regex and run store-side only
(`credential_access_awskey.yml`, `file_inclusion_remote.yml`). The sensors
match literals with Aho-Corasick and cannot run them; `soc-sigma compile`
reports the skip explicitly. That asymmetry is deliberate and recorded in
both rules.

---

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
