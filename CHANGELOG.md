# Changelog

All notable changes to `soc-core` and the platform around it. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html), with the pre-1.0
caveats spelled out in `soc_core/version.py` and repeated under
[Versioning](#versioning) below.

**Two things to know before reading it.**

This file was written after the fact, from `git log` and the documents in the
repository, not kept as the work happened. Entries describe what is in the
tree and what the commits say about it; where a commit message and the code
disagree the code wins, and where neither is clear the entry says so rather
than guessing. There are no entries for anything before the first commit.

**Nothing here has been tagged.** The repository has 22 commits and zero git
tags, and the package reported `0.1.0` on every one of them. 0.4.0 is
therefore the first version this project has ever actually claimed, not a
release in a sequence -- see [0.4.0](#040) for why that number.

---

## [Unreleased]

Honeypot revamp: Cowrie, a collector that loses nothing quietly, and a
deploy script tested end to end (in a systemd container, not yet on a VPS).

### Added
- Cowrie answers on 22, 23 and 2323 (`deploy/cowrie/`, pinned by hash). Its
  log becomes events through `soc_core/mappers/cowrie.py`, with five new
  attack classes and four rules for shell commands (`rules/shell_*.yml`).
- `soc-ingest collect` fetches every VPS log by inode through any number of
  rotations, works off a backlog over several runs and reports what was lost.
  `soc-ingest check-vps` attacks every port once and looks for the records.
- The VPS checks every sensor for a real reply every 5 minutes and restarts a
  frozen one. Sensor health tells `down`, `unreachable` and `quiet` from
  `stale`; the limit is 15 minutes (was 5).
- Passwords are stored as a keyed code (`soc_core/credhash.py`), so one list
  used from many addresses is visible without keeping any password.
- `collect --keep-days N` deletes older events, from every source. Off unless
  given; the compose puller uses 90 days.
- The dashboard shows the most requested paths, without their query strings,
  and each request's HTTP status.
- A threshold breach stays one finding when a log arrives late: the earlier
  finding is widened, and two that turn out to be one are joined.

- `ipsd` counts every packet it captures by outcome, warns within 5 seconds
  when it misses any, and writes a `Health:` line a minute. `ipsd status`
  gives the same with an exit code, and the VPS health check asks it.
- `ipsd` writes at most 300 alert lines a second and folds repeats into one
  line a minute with their number, with a share for connections whose
  handshake it saw, which forged packets cannot use up. The log stops taking alerts at 512 MB.
- Sigma rules can set the action of one pattern (`pattern_actions`).
- `ipsd` blocks through a table of its own in nftables. The allowlist is in the
  kernel too, a flushed firewall is repaired within 10 seconds, bans survive a
  restart, and an open connection is cut as well.
- `ipsd` follows connections: a keyword cut over two packets or by HTTP chunk
  sizes is found.

- One time range for every dashboard page (1 hour, 24 hours, 7 days, 30 days,
  all), kept in the page address. `/api/attack-matrix`, `/api/correlations`
  and `/api/health` take `window` in minutes like the other routes.
- A page for each attacker, opened by a click on any address in the dashboard:
  country, first and last seen, what the IPS did, attack types, ports, paths,
  and a timeline with one row for each sensor (`/api/source?src_ip=`).
- An event opens with a summary in words, above its OCSF record: what
  happened, from where, which rule matched and what the IPS did.
- Overview answers what needs attention now (`/api/overview`): sensors in
  trouble, High and Critical alerts against the period before, one large chart
  of attacks, what the IPS detected and blocked, the newest serious alerts,
  addresses never seen before, top attackers and top countries.
- `/api/stats` returns `alert_counts`: High and Critical, routine scans, and
  the rest, as three numbers that add up to `total_alerts`.

- A search box finds any address ever stored (`/api/addresses?q=`), and an
  alert the IPS blocked carries `blocked` and shows its BLOCK line.
- An Attackers page (`/api/attackers`): every address that caused an alert,
  those that several sensors saw first, sortable, with its last block.
- A click on a chart opens the events behind it. `/api/events` and the other
  filtered routes take `since_ms`, `until_ms`, `dst_port` and `blocks_only`.
- The map is a real one, kept in the app: a dot for each country, sized by its
  alerts, that opens its attackers (`/api/attackers?country=`). `/api/geo` and
  `/api/attack-matrix` count High alerts apart, as `high`.
- Honeypot begins with a chart of every connection (`/api/activity?source=`).

### Changed
- One Events page replaces Live feed, Detections and Event explorer, and
  Attackers replaces Correlation. Old bookmarks lead to the new pages.
- An attack the IPS blocked is one alert, not two: a `BLOCK` line is no longer
  an alert of its own. Both lines stay stored. An existing store is changed
  when it is first opened (schema version 2), so its past totals go down, and
  an older build then refuses to open it. Stop the collector before the
  upgrade, and copy the file first to be able to go back. The threshold rules
  no longer count a BLOCK line as one more attempt either.
- `run-stack` plays recorded traffic through `ipsd`, so its IPS alerts are real
  detections. It needs Rust instead of the IPS's Python environment, and the
  demo adds no blocks any more.
- The contract test asks the IPS itself (`ipsd match`) which rules match, not
  the IPS's Python matcher.
- Live capture on a computer with Docker is `IPS/tools/watch_lab.py`, which
  needs neither Npcap nor administrator rights (run book, section 5).
- Overview no longer lists attack classes, severities, events by sensor or
  requested paths. Attack classes are on ATT&CK and events by
  sensor on Sensors. Paths are on Honeypot, for the honeypot, and on the
  page of each attacker. No page has the severity breakdown any more.
- The dashboard opens on the last 24 hours, not on everything. Older data,
  the bundled samples included, is under "All time".
- Correlation, on the page and in `soc-ingest correlate`, gives one row for
  each address instead of one for each minute it was seen in. Findings written
  by the threshold rules no longer count as a second sensor.
- Stats for one sensor take 1.8 s at 500,000 events, was 8 s, and 0.06 s for
  the last 24 hours. Stats over everything take about 0.1 s longer. The new
  index costs ingest about 10% and 5% more disk. It is built when an existing
  store is first opened, a second for 500,000 events, and nothing can be
  stored meanwhile: with many millions, stop the collector first.
- IPS rules are no longer compiled for 443, 636 and 8443, and on 22 only the
  SSH banner rules remain. `'--`, `|id` and `;id` alert and never block. The
  honeypot's 443 is plain HTTP, so the deploy script adds it back there with
  `IPS_EXTRA_PORTS=443:80`. A setting that copies from 443 or 8443, such as
  `3000:443`, must now copy from 80.
- **Upgrading a block-mode `ipsd`:** `ipsd.service` no longer grants
  `CAP_NET_ADMIN` by default. Add it to both capability lines, or ipsd refuses
  to start and systemd retries every 5 seconds; `journalctl -u ipsd` says why
  (the VPS deploy script does it). It also uses nftables now: install
  `nftables` and `conntrack`, and remove `IPS_FIREWALL` from your override.
- `ipsd` writes `BLOCK` only after the firewall accepted the block. One that
  failed is an error with the reason, and the source's next hit after 2
  seconds tries again.
- On Linux `ipsd` blocks a source only after a completed handshake (unless
  `IPS_CONNTRACK_CHECK=off`): one it saw itself, or else conntrack is asked
  about the exact connection. In block mode
  it does not start without a working `conntrack`: `IPS_CONNTRACK_CHECK=auto`
  no longer falls back to the ACK flag alone.
- IPS, both sensors: a connection that was reset no longer proves its source.
  With about 70,000 forged packets anyone could get an address that does not
  answer blocked. `ipsd` sees handshakes itself and still blocks an attacker
  who resets right behind the attack, on an ordinary Ethernet interface and
  unless the connection was silent for 30 seconds before; the Python sensor
  only logs one.
- IPS: `IPS_BLOCK_TIMEOUT` is at most 2147483 (24 days), and an allowlist
  entry such as `::ffff:192.0.2.9` covers the IPv4 address it names.
- `ipsd list` and `ipsd unblock --all` exit with 2 when the firewall cannot be
  read, and never take that for "nothing blocked".
- A sensor that dropped packets or failed to block is `degraded` for a day,
  not for as long as the record is kept, and the detail says what it lost.
- IPS: one worker by default (was 2). An unknown rule action or a bad
  `SOC_INGEST_PORT` stops both sensors at startup instead of being ignored.
- `ipsd` parses and matches a benign request about 6 times faster.
- `deploy/honeypot-vps.sh` is rewritten: Ubuntu 24.04 only, checks before it
  changes anything, safe to run again, `ADMIN_CIDR` and a separate `PULL_KEY`
  required, admin SSH on 62222 (was 2222), a fixed-size disk per sensor, a
  self-test at the end.
- The pull key can only list and read log files (`deploy/vps/soc-logread`).
- Honeypot web events carry the port they came in on.

### Security
- The sensor accounts cannot open a connection, loopback and DNS included.
  ipsd in alert mode gives up its network rights once the capture is open and
  its capture socket can only receive (RUNBOOK §6b).
- Usernames that do not look like account names are stored as a code: bots
  often send the password in that field.

### Fixed
- Sensor health listed the threshold rules as a sensor, which was "stale"
  whenever nothing breached them. It also named only the newest loss of a
  sensor, so a failed block hid dropped packets.
- The dashboard's threat map never drew anything: it read a `geo` block that
  no route sent. It now reads `/api/geo`. The image has the `geoip` extra.
- The honeypot page's "Unique sources" stopped at 10, and its ports were
  counted over the newest 200 events only.
- Detections could miss alerts: it took the newest 200 events and hid the ones
  that were not alerts. Correlation always said 0 single-sensor sources were
  hidden. The live feed could lose an event that arrived while it loaded. A
  filter change could show the old filter's rows under the new one.
- The dashboard is usable on a phone: the list of views is behind a button.
- `ipsd` kept running when a worker, blocker or SIEM thread died. It now stops
  with exit code 3 and is restarted.
- `ipsd` did not see VLAN-tagged frames or IPv6 packets with extension
  headers, and did not say that it skips later fragments.
- ipsd on the VPS watched the loopback interface; it now gets the public one.
- A second run of the deploy script stopped at the port 22 check.
- An attack lasting over a day was a new threshold finding on every run.
- Two honeypot connections in one millisecond were stored as one.
- `socd` skipped the decoding of a whole request when one byte of it was not
  UTF-8, so a `%ff` hid any encoded attack from it.
- `/metrics` took a sensor's age from its last detection alone, so a quiet
  sensor that worked looked dead. It now uses the same time as `/api/health`,
  and `soc_sensor_up` says whether that calls the sensor alive.
- IPS, both sensors: the first detection after the collector closed the
  connection was lost, and `ipsd` counted it as sent. They now look for the
  close first, wait up to a second before they connect again, and count what
  they do not send. The Python sensor also finds a collector that starts after it.
- The honeypot page named `soc-ingest pull`, which the VPS refuses.

### Removed
- The Python version of the IPS sensor and its Flask dashboard. `ipsd`, in Rust,
  is the only sensor; entries that name "both sensors" are from before.
  This dashboard no longer links to the other one, `/api/filters` has no
  `sensor_dashboards`, and `SOC_IPS_DASHBOARD_URL` does nothing. The
  `ips-sniffer`, `ips-simulate` and `ips-unblock` commands are gone: use
  `IPS/tools/watch_lab.py`, `ipsd demo` and `ipsd unblock`.
- Blocking with ipset or iptables. `ipsd` uses nftables only: the setting
  `IPS_FIREWALL` can go, and any value but `nftables` stops it at the start.
- `integration/`: old copies of the two sensors and patches against them.

Fixes for the top 10 findings of the 2026-12-14 three-reviewer code review.

### Security
- IPS (Python and `ipsd`): the conntrack check before a block names the exact
  flow (`--sport/--dport`) and requires `[ASSURED]`. Any flow from the source
  used to count, so forged ACKs "from" the operator's address got the
  operator firewalled off the VPS (reproduced in a netns test, now a test).
- IPS: block mode on a live interface refuses to start without an operator
  `IPS_ALLOWED_IPS`. The SSH peer the sensor was started
  from is allowlisted when `SSH_CLIENT` is set (sudo and systemd drop it).
  The block queue is bounded, and a source that fails confirmation is not
  re-queued for 30 s.
- `deploy/honeypot-vps.sh`: the pull logs in as `socpull` (log groups only,
  `restrict` keys), not root; `ADMIN_CIDR` limits admin ssh; the
  capability-bearing interpreter copy is gone (ambient capability only);
  tighter unit (`SystemCallFilter`, `RestrictAddressFamilies`,
  `ProtectProc`); services restart on every run; host key fingerprints are
  printed for pinning. `soc-ingest pull` turns off agent/X11/port forwarding.
- `socd`: the 64 KiB line cap is enforced while reading (a line with no
  newline used to grow until OOM), plus an 8-client cap that evicts the
  idlest connection when it is full, if that one has been silent for 30 s.

### Fixed
- Honeypot records containing U+2028/U+2029/U+0085 (attacker-controlled) were
  split by `str.splitlines()` in `soc-ingest pull` and lost. Records are split
  on `b"\n"` only.
- An installed `soc_core` (wheel, container) found no Sigma rules and
  classified everything as benign. `setup.py` ships `rules/` as
  `soc_core/rules`; an empty rule set is an error; `/readyz` reports the rule
  count; `SOC_RULES_DIR` overrides.
- Threshold rules reported only the largest window per source: a growing burst
  produced a second finding and a later, smaller burst none. Every separate
  breach is reported, keyed on where it began, and `EventStore.upsert`
  updates it in place. The uid formula changed, so the first `--write` after
  upgrading adds findings an older run already wrote.
- `socd` stored raw out-of-range times; it now clamps and flags them like the
  receiver. For pushed detections and HTTP events, both collectors read float
  `time_ms` and string `status_code` the same way and compute the same event
  uids (they differed, so swapping collectors would have doubled events). Ops
  messages still get different uids in each.
  A new parity test sends the same NDJSON to both over real sockets.

### Added
- `soc-ingest pull --source ips` reads the VPS IPS log (detections and ops);
  `deploy/honeypot-vps.sh` installs `ipsd` in front of the honeypot (alert
  mode) when a binary is copied to `/opt/ipsd`.
- labctl runs regex-only rules (`REGEX_SIGNATURES`): remote file inclusion and
  AWS keys reach the sensor their rules name. `soc-sigma compile` fails when a
  rule targeting a sensor cannot be compiled for it (`--allow-unsupported`,
  or `x-soc-platform.sensor_gaps` for an accepted, recorded gap).
- `docker-compose.yml` profiles: `vps` (a `puller` service; the image now has
  `openssh-client`) and `browser` (a Caddy proxy on 127.0.0.1:5101 that
  injects the dashboard token, so the React UI works against the container).

Not yet verified on a real VPS: the deploy script changes, `ipsd` under the
deploy's drop-in, and the `puller` service (the image was not rebuilt here).

---

## [0.4.0] <a id="040"></a> — not yet tagged (version set 2026-12-13)

Four milestones' worth of work that shipped under one wrong version number.
The roadmap in `README.md` and the per-week plans divide this project into
four weeks; all four are in the tree, so the minor number is 4. It says the
fourth milestone's **work** is here, not that it is proven -- the single
largest piece of that week, the Rust collector, has still never been
compiled. See [Known limitations](#known-limitations-in-040), which is not a
footnote section: two of the entries in it would change how you read the
numbers in this file.

Dates below are commit dates (2026-09-17 for the initial import, then
2026-12-10 to 2026-12-13).

### Added

- **The platform, as one commit** (2026-09-17). OCSF 1.5.0 normalization for
  two independent sensors: `mappers.ips` (`ips_events.log` → Detection
  Finding, class 2004), `mappers.labctl` (HTTP access log → HTTP Activity,
  class 4002), and `mappers.ops` (sensor housekeeping → health records, kept
  out of the event counts). An 11-class attack taxonomy mapped to MITRE
  ATT&CK; a SQLite event store with deterministic, idempotent event uids;
  Sigma rules in `rules/*.yml` as the single source of signature truth,
  compiled to each sensor's native format; a Flask dashboard over the store;
  optional native emit hooks for both sensors; applyable integration patches
  against both sensor repositories; and the CI workflow.
- **`soc-ingest listen`** — the TCP/NDJSON push receiver, as a command.
  `IngestReceiver` existed from the start and nothing outside the test suite
  could start it, so the live path both sensors were written to use had no
  entry point; backfill covered for it well enough that the gap was easy to
  miss.
- **A six-process bring-up** (`scripts/run-stack.ps1` / `.sh`, 2026-12-10)
  that starts the collector before any sensor. The sensors push
  fire-and-forget: an event sent before the socket is bound is lost with no
  error anywhere, so the order is load-bearing rather than tidy.
- **`socd`, a Rust collector** (2026-12-10) — tail, listen, match, write
  OCSF, with one Aho-Corasick automaton over every rule, plus a
  cross-language parity harness driven by exported test vectors and Python's
  verdict for each. **Never compiled** — see Known limitations.
- **A multi-protocol honeypot sensor** (`honeypot/`, 2026-12-11) with
  bounded capture, and `deploy/honeypot-vps.sh` to put it on a disposable
  remote host under a hardened systemd unit.
- **An SSH pull transport** (`soc-ingest pull`, 2026-12-11) for honeypot
  logs. The home side initiates: the honeypot holds no credential that
  reaches anything here and cannot open a connection inward, which is the
  whole reason this is a pull rather than the tidier-looking push.
- **A React dashboard with nine views** (`dashboard-ui/`, 2026-12-11), built
  into the Flask app's static tree so `soc-dashboard` serves it without
  knowing React exists, with the chart bundle split out from the shell.
- **Offline country lookup for source addresses** (2026-12-11) — no external
  geolocation service in the request path.
- **A held-out benign corpus** (`samples/benign-holdout.log`, 2026-12-11),
  enumerated from documented product and protocol conventions without
  reference to any rule, plus the detection fixes measuring against it found.
- **Architecture documentation** (`docs/ARCHITECTURE.md`, 2026-12-11): five
  rendered diagrams and one SQL-injection attempt followed from the wire to
  the pixel.
- **Operational endpoints on the dashboard**: `/healthz` (liveness --
  deliberately touches nothing else, so a locked store cannot become a
  restart loop), `/readyz` (readiness -- the store opens, answers a query,
  and its schema generation is one this build understands) and `/metrics`.
  Both health endpoints are reachable without a credential by design.
- **A shared-bearer-token mode for the dashboard.** Optional on a loopback
  bind, **mandatory anywhere else** -- binding off loopback with no token
  raises `InsecureBindError` and the process does not start, and under a
  WSGI server, where the app cannot see its own bind address, a request from
  a non-loopback peer is refused with 403 instead. What it does not do is
  stated in `app.py` and repeated here: a browser cannot attach the header to
  its own `fetch` calls and `EventSource` cannot send headers at all, so a
  token deployment is `curl -H` or a header-injecting reverse proxy, not a
  browser console.
- **Structured logging** (`soc_core.logging`) — one configuration point,
  `SOC_LOG_LEVEL` and `SOC_LOG_FORMAT` (`text` or `json`), taken from the
  environment because the daemons are started by systemd units and a unit
  file sets environment variables, not argparse flags.
- **A single source of truth for the version**, this changelog, a container
  image and a compose file, and `--version` on `soc-ingest` and `soc-sigma`
  (this change). `pyproject.toml` reads the version from
  `soc_core/version.py` through `[tool.setuptools.dynamic]`, so the metadata
  and the code cannot disagree; `tests/test_packaging.py` checks the built
  wheel's metadata against the module, that the wheel carries the static
  files the dashboard needs, and that every declared console script imports.

### Changed

- **Four covering indexes on the event store** (2026-12-10). A dashboard
  refresh at 50,000 events went 190 ms → 61 ms (`attack_matrix` 8.9x,
  `sensor_health` 8.2x, `stats` 4.9x). The cost is real and was measured,
  not estimated: ingest falls from ~52,500 to ~41,000 events/second (−22%)
  and the database grows 4%. Taken because the sensor advertises 10,000
  packets/second, leaving ingest roughly 4x headroom, while dashboard
  latency is what a human waits on. A fifth index bought 2 ms and was
  dropped.
- **The store probes its schema instead of replaying it** (2026-12-13).
  `EventStore.__init__` used to execute `schema.sql` and commit on every
  open, so each dashboard GET took a brief write transaction to re-create
  tables that already existed -- which under WAL serialised against the
  ingest writer. It now checks `PRAGMA user_version` and `sqlite_master`
  first and writes only when something is missing: 0.12 ms to reopen a
  current store, against 0.011 ms for a bare connect and the 2.5 ms it used
  to cost.
- **Chart.js is vendored** under `dashboard/static/vendor/` (2026-12-13)
  rather than loaded from a CDN, and the legacy renderer guards against a
  missing one. `pyproject.toml`'s package-data glob was widened in the same
  area: `dashboard/static/*` does not cross a directory separator, so
  neither the vendored library nor the built React bundle was ever packaged
  -- a `pip install` shipped a dashboard that fell back to the legacy page
  and then 404'd its own chart library, rendering every panel blank.
- **IPS rate-limit warnings** are one line per 5 seconds with a count
  (2026-12-10), not one line per packet.
- **Product names are stored as salted digests** (2026-12-10), with a
  pre-push guard (`scripts/preflight.py`) that enforces their absence. The
  digests are explicitly **not** secret -- the name set is short and public,
  so the plaintext is recoverable with a dictionary in seconds. Secrecy was
  never the requirement; the absence of the names from the repository is.

### Fixed

- **Successful logins were silently dropped from pushed events**
  (2026-12-10). A uid collision in the push path turned real events into
  duplicates of each other; the count the dashboard showed was wrong in the
  direction nobody checks.
- **Events with no distinguishing content now get a content-derived fallback
  uid** (2026-12-11), and the store counts dropped packets rather than
  absorbing them.
- **Detection gaps found by the held-out corpus** (2026-12-11) -- the
  corpus was built to find them and did; they are closed and pinned by
  tests.
- **The pull transport survives rotation, truncation and failure**
  (2026-12-13): byte offsets persist, the offset only advances after a
  successful write, a backlog that exceeds the per-run fetch cap is reported
  **as a loss** on stderr instead of being skipped silently, and one
  unparseable line costs one line instead of wedging the collector
  permanently.
- **Threshold rules bound the window and the event time together**
  (2026-12-13), rather than two clocks that could disagree.
- **Access-log parsing fixes** (2026-12-10) and **test-suite portability on
  Windows paths** (2026-12-11).
- **Honeypot capture is bounded** and its listeners are tested
  (2026-12-11 onward).

### Security

- **Credentials are redacted before they reach the store** (2026-12-13).
  A honeypot and a lab range collect login attempts; those payloads contain
  passwords that are frequently real and reused, and an event store is not
  the place to accumulate them.
- **Lab targets bind loopback by default.** `docker run -p 8080:80` binds
  `0.0.0.0`, so a range of deliberately vulnerable services was reachable
  from anything that could route to the machine. Now loopback by default
  with an explicit `--expose` opt-in that warns, and `status` reads the real
  binding back from Docker instead of reporting what it intended. *(In the
  `CLI_lab` repository; recorded here because it is the platform's most
  serious finding to date.)*
- **The IPS's per-source threshold state is bounded.** It created an entry
  for every source address seen, reclaimed at most every 30 seconds and only
  on the non-blocking path; 200,000 spoofed sources produced 200,000
  retained entries and 145.1 MB in 0.7 s, and source addresses are read off
  the wire and never validated. So the cheapest way to defeat the sensor was
  not to evade a signature but to spray until the process died. Now capped
  at 50,000 tracked sources with singletons-first eviction. **The limit this
  replaces it with is real: an attacker whose hit rate is far below the
  cap's churn rate is evicted between hits and never blocked.** No bounded
  tracker avoids that. What makes it survivable is that the condition is
  observable -- heavy spray drives the eviction counter up, which a spray
  cannot suppress. **Alert on `evictions`, not only on blocks.** *(In the
  `IPS` repository.)*
- **The dashboard is read-only at the HTTP surface.** Every route is a GET
  that observes the store; there is no endpoint that can start a target,
  install a firewall rule or change a detection rule. A console that
  displays live attack payloads must not also be a control plane for the
  things being attacked. Pinned by `test_dashboard_is_read_only`.
- The event-stream endpoint is bounded: a client that falls behind is shed,
  and the events it missed are reported to it as `dropped` rather than
  disappearing.

### Known limitations <a id="known-limitations-in-040"></a>

Recorded because this project records them. A changelog that lists only wins
is the same artefact as a green test run that never asserted anything.

- **`socd` has never been compiled.** It is roughly 2,700 lines of Rust
  written without a Rust toolchain available. The parity harness and CI are
  wired to exercise it the moment `cargo build` succeeds, and the parity
  tests **skip** until then -- CI has a step that fails if they were
  skipped, which is the right pattern and is currently the reason that job
  would not be green. This is the largest unproven claim in the repository,
  and the README says so too.
- **The container image in this release has never been built.** No Docker
  daemon was available where it was written. Everything checkable without
  one was checked -- every path it copies exists, the wheel builds and
  contains what the image installs, the entry points resolve, the base
  images are pinned to digests read from the registry -- and none of that is
  the same as `docker build`. Treat the first build as a debugging session,
  not a verification.
- **The false-positive rate is 3.44%, not 0.00%.** Two benign corpora exist
  and they measure different things. `samples/benign.log` is a *regression*
  corpus: it was written alongside the rules and 27 of the 54 negative
  vectors in `rules/*.yml` appear in it verbatim, so its 0.00% says only
  that fixed false positives have not come back. `samples/benign-holdout.log`
  is the *measurement* corpus, enumerated without reference to any rule, and
  the rule set scores 3.44% on it. Quoting the regression figure as a
  false-positive rate overstates the rule set by roughly five times. The
  residue is `<script`, `javascript:` and `union all select` appearing in
  search queries and documentation titles, which substring matching on an
  unparsed request cannot separate from the attacks they name; fixing it
  needs field-aware matching, not tuning.
- **IPS findings mapped from the text log carry no matchable content.**
  `ips_events.log` records which rule fired, not what it fired on, so a
  content-based rule can never fire on an event ingested that way, and a
  backtest over such events reads as "rule too narrow" when it means "no
  data". `soc-sigma backtest` now reports those events separately. The
  lossless path is the native emit hook.
- **`soc-sigma` cannot find its rules from an installed wheel.** (Fixed since;
  see [Unreleased](#unreleased).)
  `RULES_DIR` resolves to `<repository>/rules`, two directories above the
  package, so the rule tooling works from a checkout and not from a
  `pip install`. Not worked around in the container image with a copy of the
  rules in a path the code does not consult; the image runs the collector
  and the dashboard, which do not need rules.
- **A token-protected dashboard has no browser UI.** Stated above and worth
  stating twice, because the React dashboard is the most visible thing in
  the project and it does not work in the one configuration that is safe to
  expose. A browser-facing login would mean cookies and sessions, which this
  design deliberately does not have.
- **Filtered `stats` is slower than unfiltered** (27 ms vs 14 ms): filtering
  defeats the covering indexes. `correlate_by_source_ip` at 31 ms is the
  slowest query left; a two-phase version was measured at 18 ms and not
  written.
- **Live packet capture is not exercised** by the bring-up script or by CI.
  The sniffer needs administrator rights and Npcap, so the stack runs a
  traffic simulator writing the same log format. Everything downstream of
  the log -- matcher, mappers, store, dashboard -- is the production path;
  the capture itself is not.
- **The dashboard terminates no TLS.** The bearer token is sent in clear
  text and is only a secret behind a TLS-terminating reverse proxy.
- **The lookalike backstop in the pre-push guard is disabled for files whose
  first 8 KB are under 90% ASCII**, with no finding and no detail line --
  the guard's own rule that "I could not check must never read as nothing is
  wrong" applied everywhere except there. Narrow, and not fixed.

---

## Versioning

- **0.y.z means no compatibility promise.** The store schema, the dashboard's
  JSON routes, the ingest wire format and the Sigma rule dialect are all
  still moving, and several moved in the last week. A minor bump (0.4 → 0.5)
  may break any of them; pin exactly, or at widest `>=0.4,<0.5`.
- **Patch bumps are fixes only** -- no route, column, field or flag added or
  removed.
- **The cross-process interfaces carry their own version numbers**, because
  a Rust collector built against protocol 1 needs to know about protocol 2
  whatever the Python package calls itself: `PROTOCOL_VERSION`
  (`soc_core.ingest.protocol`), `SCHEMA_VERSION` (the store, checked by
  `/readyz`), `rulepack_version` (the compiled rule pack), and
  `OCSF_VERSION`, which tracks upstream OCSF rather than this project.
- **1.0.0 is withheld**, on three checkable conditions, none of them true
  today: `socd` compiles and the parity tests run instead of skipping; the
  store schema survives a release without a migration; and the dashboard has
  an authentication story that works in a browser rather than only behind a
  header-injecting proxy.

<!-- Both links are dead until someone tags v0.4.0; there are no tags in this
     repository yet. Left here as the shape the links take, not as working
     references -- a compare link against a tag that does not exist 404s, and
     a changelog that quietly 404s is worse than one that says why. -->
[Unreleased]: https://github.com/DaaneshB/SIEM/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/DaaneshB/SIEM/releases/tag/v0.4.0
