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
| [Rust](https://rustup.rs) | `ipsd` (the IPS) and `socd` | `cargo --version` |
| MSVC C++ build tools | everything in Rust, on Windows | `link.exe` on PATH |
| Docker Desktop | real lab targets only | `docker ps` |
| Node 18+ | rebuilding the dashboard UI only | `node --version` |

Nothing needs Administrator, except removing firewall rules that the old Python
IPS left on Windows (section 8).
Nothing except the lab targets, and the IPS watching them, needs Docker.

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
.\.venv\Scripts\python.exe -m pytest -q
cd IPS;     .\.venv\Scripts\python.exe -m pytest -q; cd ..
cd CLI_lab; .\.venv\Scripts\python.exe -m pytest -q; cd ..
```

Use **each project's own** interpreter. Running one project's suite with
another's venv mostly works by accident and fails confusingly where it
doesn't.

Skips that name `socd` or `ipsd` go away once those are built, in steps 3
and 4.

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
| 2 | `soc-ingest backfill` | the bundled samples, so the dashboard has history under "All time" |
| 3 | `soc-dashboard` | HTTP 5100 |
| 4 | `labctl watch` | CLI_lab's live push into the collector |
| 5 | `soc-ingest tail` | the IPS log into the store |
| 6 | traffic | `ipsd` playing a recorded capture, and labctl's simulator writing an access log |

The collector is first because the sensors push fire-and-forget: anything
emitted before the socket binds is not sent again later. Most attacks in the
capture come from the three addresses that labctl's simulator also uses, so
some land on **both** sensors, which is what the Attackers page exists to
find.

The IPS alerts are real detections in recorded packets
(`IPS/demo/traffic.pcap`). Nothing is blocked, so the demo adds no blocks.
The script builds `ipsd` first, which needs [Rust](https://rustup.rs).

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
Test-Path .\.venv\Scripts\python.exe, .\CLI_lab\.venv\Scripts\python.exe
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

### The views

| Group | View | Reads |
|---|---|---|
| Monitor | Overview | `/api/overview`, `/api/health`, `/api/geo`, and `/api/events` for the newest alerts |
| Monitor | Events | `/api/events`, `/api/filters`, and `/api/stream` (SSE) while Live is on |
| Investigate | Attackers | `/api/attackers` |
| (not in the menu) | Attacker: click any address | `/api/source` and `/api/events`, `src_ip=` |
| Monitor | Map | `/api/geo` |
| Detect | ATT&CK | `/api/attack-matrix` |
| Operate | Honeypot | `/api/activity`, `/api/stats` and `/api/events`, `source=honeypot` |
| Operate | Sensors | `/api/health` |

One time range, chosen at the top right, applies to every view: the last hour,
24 hours (the default), 7 days, 30 days, or all time. It is part of the
address, as in `#/events?range=7d`, and so are the filters on Events, so a
reload or a bookmark keeps them.
The bundled samples are from July 2026: choose **All time** to see them. On
Sensors the range limits the counts; status and times are always the
latest. On the attacker page it limits everything but First seen, Last seen and
the IPS line, which cover the whole store. A click on an event shows it in
words first and the OCSF record below (`/api/event/<uid>?summary=1`).
"Blocked" means the IPS log says so. An IPS that only pushes to the collector
reports what it decided, before the firewall answers, and is shown as that.
Every alert is counted once: as High and critical, as a routine scan
(a port or web scan below High), or as another alert.

Overview is the page to look at every day. Sensors that are silent, down, out
of reach, quiet or missing traffic are named at the top; once the page has
loaded and nothing is there, all of them are well. The three alert counts are
compared with the equally long period before, if the store has it. New
addresses are the ones with no event before the chosen range. The numbers
renew every 10 seconds, the countries every 30. Click a name above the chart
to hide that kind of alert.

Events opens on the High and Critical alerts and stands still until
**Refresh**. **Everything** lists what caused no alert too. **Live** adds
events as they are stored; **Pause** holds the list still, and **Continue**
goes on with the newest 300. A
click on a chart opens the events of that moment, and the exact period then
stands above the list: remove it, or choose a time range, to leave it.

Attackers lists every address that caused an alert, those that several sensors
saw first. Click Sensors, High alerts or Last seen to sort by it. At most the
first 100 are shown. Old bookmarks to Live feed, Detections, Event explorer
and Correlation open the page that replaced them.

The map has one dot for each country, in the middle of it: the larger, the more
alerts, and red once one of them is High or Critical. Click a country, there or
in the list, for its attackers; on a touch screen the first tap on a dot shows
its numbers. ATT&CK has a column for each tactic that was
seen; the stronger the colour of a technique, the more events, and a click
lists them. Honeypot begins with every connection over time, those without an
alert too. Sensors shows those with a problem first.

The map draws no dot without a GeoLite2 database — see
*Geolocation* below. That is deliberate: a map with no dots is honest, and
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
.\.venv\Scripts\labctl.exe up juice-shop         # loopback only
.\.venv\Scripts\labctl.exe status                # the real binding, and whether it is contained
.\.venv\Scripts\labctl.exe down --all
```

`up` binds to 127.0.0.1 and has no option to publish anywhere else: these are
deliberately vulnerable services. Each one runs on a network of its own, with
no route to the internet or to other targets. `down --all` also finds a container whose
catalog entry was removed, and asks first if its image is not in the catalog
either.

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

`labctl attack` closes the packet half: real requests over loopback to the
target, where the IPS captures them.

```powershell
.\.venv\Scripts\labctl.exe attack juice-shop --list       # payloads, send nothing
.\.venv\Scripts\labctl.exe attack juice-shop              # one pass, 19 requests
.\.venv\Scripts\labctl.exe attack juice-shop --count 200 --delay 0.1
```

The host is **hardcoded to 127.0.0.1** and the port is
the one docker reports for that container.
There is no host argument and no override: a traffic generator that can be
aimed is a port scanner, and this one can only reach a service on the
loopback interface of the machine running it.

Each payload carries a pattern from `rules.json`. The rule that fires may be
a different one — the matcher returns whichever pattern ends earliest, so a
traversal URL carrying `id_rsa` trips the `../../` rule first. Both are true
positives.

Full chain, three windows, none of them elevated:

```powershell
# 1  stack
.\scripts\run-stack.ps1 -NoTraffic

# 2  the target, then the IPS beside it
cd CLI_lab; .\.venv\Scripts\labctl.exe up juice-shop; cd ..
.\.venv\Scripts\python.exe IPS\tools\watch_lab.py juice-shop

# 3  traffic
cd CLI_lab; .\.venv\Scripts\labctl.exe attack juice-shop --count 100
```

`watch_lab.py` runs `ipsd` in a Linux container that shares the target's
network, so it sees that target's traffic and nothing else. It builds the
image from `IPS/` first, which takes minutes once and seconds after that. It
adds what `ipsd` reports to `ips_events.log`, which `soc-ingest tail` is
already feeding into the store, so the alerts reach the dashboard. It only
watches: nothing is blocked.

The alerts name Docker's gateway, a private address, as the source, not
`127.0.0.1`: that is who the target sees, too.

### Making the IPS see lab traffic — `IPS_EXTRA_PORTS`

**Juice Shop listens on 3000, and no signature covers port 3000.** Without
this setting the IPS captures nothing from it, and the gap does not look like
a failure anywhere. `watch_lab.py` sets it for you, for every port of the
target that no rule covers. Set it yourself where `ipsd` runs by hand.

Syntax is `PORT` or `PORT:LIKE_PORT`, comma-separated. A bare port means
`:80`. `IPS_EXTRA_PORTS=5433:5432` would treat a non-default Postgres as
Postgres.

It says whose signatures apply to the port. Widening the capture alone would
do nothing, because every rule names its ports. Aliasing to a port no
signature covers refuses to start rather than capturing traffic that could
never match.

DVWA needs nothing: it listens on 80 in its container. 443 and 8443
have none, because what is on the wire there is normally encrypted. If a
target speaks plain HTTP on one of them, add it: `IPS_EXTRA_PORTS=8443:80`.

## 6. Live packet capture

`ipsd` captures on Linux only. On this computer that means in Docker, beside
a lab target: section 5, "Getting real traffic out of a target". On a server
it is section 6c. Start in `alert` mode, which records and never blocks, and
watch what it *would* have blocked before you let it.

It prints a line every 10 seconds whether or not traffic arrived, so a quiet
network and a dead sensor do not look the same. `IPS_HEARTBEAT_SECONDS`
changes the interval; `0` turns it off.

```
[2026-12-24 12:44:02.752] [INFO] sniffing -- 1284 captured, 310 inspected, 37/s
[2026-12-24 12:44:12.761] [INFO] sniffing -- 0 captured, 0 inspected, 0/s -- nothing seen yet
```

If it stays at `nothing seen yet`:

| Check | Why |
|---|---|
| `ipsd` watches the right interface | `IPS_INTERFACE`; `watch_lab.py` uses the target's `eth0` |
| A rule covers the port | "Monitoring ports" at the start lists them; add others with `IPS_EXTRA_PORTS` |
| The target gets the traffic | `labctl attack` prints a status such as `200` for each request that arrived |

## 6b. Honeypot on a disposable VPS

Real attackers, nothing of yours on the box.

| Port | Answered by | Runs as |
|---|---|---|
| 22, 23, 2323 | Cowrie (fake SSH and Telnet, with a fake shell) | `cowrie` |
| 80, 443, 8080, 445, 3389 | our listener (`honeypot/`) | `honeypot` |
| all, read-only | `ipsd` in alert mode | `ipsd` |
| 62222 | the real SSH, from your address only | root, `socpull` |

**What has been tested:** the whole deploy, in a throwaway Ubuntu 24.04
machine with systemd: first run, re-runs, a reboot, an attacker session, a
flood, a full log disk and a frozen sensor. **Not yet on a real VPS.**

### Before you buy

You need Ubuntu **24.04**, root login, 2 cores, 4 GB of memory and about 25 GB
of free disk, and a console in the provider's panel that works without SSH.
Ask the provider in writing whether a honeypot is allowed. A provider with a
firewall of its own, outside the server, is worth more than a cheaper one: it
still holds if this machine does not. In such a firewall, let in TCP 22, 23,
80, 443, 445, 2323, 3389 and 8080 from everywhere and **62222 from your
address**, before you run the script: it moves SSH there.

### 1. Keys, once

Two keys. The second can only list and read log files.

```powershell
ssh-keygen -t ed25519 -f $HOME\.ssh\honeypot_admin
ssh-keygen -t ed25519 -f $HOME\.ssh\soc_pull      # press Enter twice: no passphrase
```

Put `honeypot_admin.pub` on the VPS (in the provider's panel when you create
it, or into `/root/.ssh/authorized_keys` over its console). If you made the
VPS with a key only, root has no password and the console will not let you in.
Log in over SSH, run `passwd root`, and **try the console once**. It is your
way back when your home address changes; SSH never accepts the password.

### 2. Copy and run

```powershell
# from SIEM_Proj; a Linux ipsd, built in Docker
docker build -t ipsd -f IPS/ipsd/Dockerfile IPS
docker create --name ipsd-x ipsd; docker cp ipsd-x:/usr/local/bin/ipsd .\ipsd; docker rm ipsd-x

$vps = "root@<vps>"; $key = "$HOME\.ssh\honeypot_admin"
# Must work without a password. If it does not, stop: the key is not in place.
ssh -i $key -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no $vps 'mkdir -p soc/ipsd'
scp -i $key -r honeypot deploy "${vps}:soc/"
scp -i $key ipsd IPS/Configurations/rules.json IPS/ipsd/deploy/ipsd.service "${vps}:soc/ipsd/"

Get-Content $HOME\.ssh\soc_pull.pub      # copy this line
ssh -i $key $vps                         # log in and stay logged in
```

On the VPS, in that window:

```bash
ADMIN_CIDR=<your-ip>/32 PULL_KEY='<the line you copied>' bash soc/deploy/honeypot-vps.sh
```

It checks everything it can before it changes anything, and ends with a
self-test: every port belongs to the right account, and none of those
accounts can open a connection, while root can. If it stops, fix what it
names and run it again, also when the connection dropped. **Try
`ssh -p 62222` in a second window before you log out of the first.**

Settings are remembered; the list is at the top of the script. For a later run
port 22 is the honeypot, so use `scp -P 62222` and `ssh -p 62222`, and give
only what changes:

```powershell
ssh -p 62222 -i $key $vps 'bash soc/deploy/honeypot-vps.sh'
```

**If your home address changes** you are locked out of SSH. Log in on the
provider's console and run
`ADMIN_CIDR=<new-ip>/32 bash /root/soc/deploy/honeypot-vps.sh`.

### 3. Prove it from home

```powershell
$py = ".\.venv\Scripts\python.exe"
# Compare the fingerprint this shows with those the deploy printed, then "yes".
# It answers "only list and read are allowed": that is right.
ssh -p 62222 -i $HOME\.ssh\soc_pull socpull@<vps>

& $py -m soc_core.ingest check-vps --host socpull@<vps> --identity $HOME\.ssh\soc_pull
```

It knocks on all eight ports from your PC, fetches the logs and looks for each
knock and for the alert `ipsd` must raise. Many home providers block outgoing
port 445, so a failure there alone may be yours. Your own address is now in the store; leave
it out of anything you publish.

### 4. Fetch every 5 minutes

With Docker, `docker compose --profile vps up -d` does it. It needs
`SOC_PULL_HOST`, `SOC_PULL_KEY_FILE`, `SOC_DASHBOARD_TOKEN`, and the file
`.secrets/vps_known_hosts` with the line `ssh` just added to
`$HOME\.ssh\known_hosts`. Without Docker, while you are logged in to Windows:

```powershell
$run = "-m soc_core.ingest collect --host socpull@<vps> --identity `"$HOME\.ssh\soc_pull`""
Register-ScheduledTask -TaskName "soc-honeypot-collect" `
  -Action (New-ScheduledTaskAction -Execute (Resolve-Path $py).Path -Argument $run -WorkingDirectory (Get-Location)) `
  -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)) `
  -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable)
```

One run fetches all logs and evaluates the threshold rules. It deletes nothing
from the store unless you add `--keep-days 90`, which removes older events from
**every** source, your own lab runs included. The Docker service does that with
90 days (`SOC_KEEP_DAYS`), in its own store. The PC may be off for days: the VPS keeps
30 days, and the next runs work through the backlog, 64 MB per log each.
Anything that can no longer be fetched is reported as `bytes lost`, and the
collector shows `degraded` for a day. It stops, and says so, when this PC has
less than 2 GB free or the store holds more than 20 GB (`--keep-days` makes
room). Back up `~/.soc/credential-hash.key`: it makes the password
codes comparable over time.

### Reading its state

`soc-ingest health`, or the Sensors page:

| Status | Meaning | Do |
|---|---|---|
| `healthy` | checked in the last 15 minutes, traffic arriving | |
| `degraded` | records were lost or unreadable in the last day, or the last run was cut short; for `ips`, packets, alerts or blocks lost in the last day | `soc-ingest health` says which |
| `quiet` | the VPS check passes, no traffic for 12 hours | look for a provider firewall |
| `down` | the VPS check failed; the detail names the port | it restarts itself after 3 failures; then `journalctl -u <unit>` |
| `down` (collector) | this PC stops the collection: disk, store, key or state file | the detail says which |
| `unreachable` | the last collection failed | provider status, your address, `ssh -p 62222` |
| `stale` | nothing heard for 15 minutes | is the scheduled task running? One sensor only: it was switched off, or a deploy stopped halfway |

On the VPS: `soc-selftest`, `systemctl status cowrie honeypot ipsd`,
`tail -1 /var/log/soc-health/health.ndjson`.

### If something is wrong

- **You suspect a break-in, or the provider complains:** stop the VPS in the
  provider's panel, fetch nothing more from it, reinstall it and deploy
  again. That is the plan, not a failure. Do not log in to look around. The
  new machine has a new key: `ssh-keygen -R "[<vps>]:62222"`.
- **Provider flags the CPU:** lower `CPU_PERCENT` (100 is one core).
- **Update Cowrie:** regenerate `deploy/cowrie/requirements.lock` as its first
  lines say, copy, run the script. The old version stays in `/opt/cowrie`.
- **Security updates** install themselves, with a restart at 09:30 UTC when
  one needs it.

### If `ipsd` blocks (`IPSD_MODE=block`)

- `ipsd list` shows the banned addresses and `ipsd unblock x` lifts a ban. A
  ban ends by itself after a day. Bans survive a restart of `ipsd`, not a
  reboot.
- `nft list table inet ipsd` shows the rules with the number of packets they
  dropped. Do not edit them: `ipsd` puts its table back within 10 seconds.
- `Firewall repaired` in its log: something flushed or changed the table. The
  sensor stays `healthy`, so look for this line. If it repeats, find out why.
- `Failed to block`: the firewall or conntrack failed, and the line says why.
  The SIEM shows the sensor `ips` as `degraded` for a day.
- To stop blocking, run the deploy script again with `IPSD_MODE=alert`. That
  lifts every ban.

### Known limit

Cowrie and our listener cannot open a connection or fill the system disk even
if they are taken over. In alert mode `ipsd` cannot send either: it gives up
the right to raw sockets once its capture is open and makes that one socket
receive-only. In block mode it does the same, but has to keep the right to
change the network for the firewall tools, so there a taken-over `ipsd` could
still do harm.

### What is stored about attackers

No password: only a keyed code that is the same for the same password.
Commands are kept with secrets removed by pattern, which can miss a form
nobody thought of. The raw logs, passwords included, stay on the VPS for up to
30 days. Usernames that do not look like account names are stored as codes.

Home starts every connection. No key, tunnel or mount goes onto that box, and
the SIEM never runs there. `soc-ingest pull --path` still fetches a single
file from a machine set up some other way. It and `collect` read the IPS
log as UTC; set `SOC_IPS_LOG_TZ` if that machine is not on UTC (a `+HH:MM`
offset works everywhere; a zone name on Windows needs `tzdata`).

Run it locally first to see the shape of the data:

```powershell
.\.venv\Scripts\python.exe -m honeypot --host 127.0.0.1 `
    --ports 2222:ssh,2323:telnet,8080:http --log honeypot.ndjson
```

### Geolocation

Country-level, offline, optional. Without a database every public address
reads `unknown`, and the map says so rather than invent dots.

```powershell
.\.venv\Scripts\python.exe -m pip install geoip2
$env:SOC_GEOIP_DB = "C:\path\to\GeoLite2-Country.mmdb"
```

Set it before starting `soc-dashboard`, which opens the file once. Under
Compose the package is in the image and the path is already set; copy the file
onto the store volume and restart:

```bash
chmod 644 GeoLite2-Country.mmdb      # the container is not root
docker compose cp GeoLite2-Country.mmdb dashboard:/var/lib/soc/
docker compose restart dashboard
```

Download it yourself from MaxMind — it is their data under their licence and
is not redistributed here. Special-purpose ranges (RFC 5737 documentation,
RFC 1918 private, loopback, CGNAT) resolve to a named scope and are never
given coordinates, so the lab range cannot end up plotted at 0,0 in the Gulf
of Guinea.

## 6c. The IPS sensor (`ipsd`) — not yet run on the VPS

`ipsd` follows connections: it finds a keyword cut over two packets, and
blocks an attacker who resets every connection (on an ordinary Ethernet
interface, which the log says at the start if it is not one, and unless the
connection was silent for 30 seconds before). It has been tested in
containers and Linux network namespaces, not on the VPS yet. Run it there in
alert mode for a day before trusting it to block.

```powershell
cd IPS\ipsd
cargo build --release                    # everything but live capture, builds anywhere
cargo test --release
cd ..
.\ipsd\target\release\ipsd replay --pcap demo\traffic.pcap --events -
.\ipsd\target\release\ipsd config --dump
'{"payload": "GET /?q=1 union select 1", "port": 80}' | .\ipsd\target\release\ipsd match
```

On the VPS (Linux), live:

```bash
apt install libpcap0.8 nftables conntrack            # build also needs libpcap-dev
cargo build --release --features live
sudo IPS_INTERFACE=eth0 IPS_MODE=alert \
  ./target/release/ipsd run --rules ../Configurations/rules.json
ipsd status                # 0 working, 1 losing packets or blocks, 2 stopped or silent
ipsd list                  # what it blocked
ipsd unblock --all         # undo
```

To run it as a service without root use `IPS/ipsd/deploy/ipsd.service`
(install steps at the top of the file), or the container in
`IPS/ipsd/Dockerfile`. Both start in alert mode. Set
`IPS_ALLOWED_IPS` to your own address before switching to `IPS_MODE=block`.

## 7. Read the results

```powershell
.\.venv\Scripts\python.exe -m soc_core.ingest stats
.\.venv\Scripts\python.exe -m soc_core.ingest correlate     # the payoff
.\.venv\Scripts\python.exe -m soc_core.ingest health
```

`correlate` is the thing neither sensor can do alone: source addresses seen
by the network sensor *and* the application log inside the same window, one
line for each address with everything it did in the last 24 hours of data.

## 8. Clean up after a live run

Where `ipsd` ran in `block` mode:

```bash
ipsd list                      # what it has blocked
ipsd unblock --all             # remove every block it made
ipsd unblock --all --dry-run   # only say which
```

The blocks are read back from the firewall, not from process memory, because
they outlive the process that made them.

The Python IPS, gone since 2026-12, could leave rules in the Windows firewall,
and `ipsd` does not know them. In an Administrator PowerShell window, the first
line shows them and the second removes them:

```powershell
Get-NetFirewallRule -DisplayName 'IPS Block *'
Get-NetFirewallRule -DisplayName 'IPS Block *' | Remove-NetFirewallRule
```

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
```

---

## Ports and environment

| Port | What |
|---|---|
| 5100 | unified SIEM dashboard |
| 5140 | collector, sensors push here (loopback only) |
| 3000 / 8080 | lab targets, loopback only |

| Variable | Default | Notes |
|---|---|---|
| `SOC_STORE_PATH` | `soc_events.db` | event store |
| `SOC_IPS_LOG_TZ` | `local` | **`UTC` for the bundled samples, `local` for live logs.** Set it per command, not globally — the wrong one shifts every event by your UTC offset and reports a live sensor as stale |
| `SOC_INGEST_PORT` | `5140` | collector |
| `SOC_DASHBOARD_PORT` | `5100` | dashboard |
| `IPS_MODE` | `alert` | `alert` or `block`; refuses anything else |
| `IPS_INTERFACE` | `lo` | what `ipsd` captures on |
| `IPS_ALLOWED_IPS` | — | comma-separated; loopback always included |
| `IPS_EXTRA_PORTS` | — | ports to inspect that no rule names, section 5 |
| `IPS_CONFIRM_BLOCK` | — | `1` to allow blocking on a live adapter |
| `LABCTL_ACCESS_LOG` | bundled | point `watch` and the simulator at one path |
