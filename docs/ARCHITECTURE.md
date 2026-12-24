# How data moves through this project

Five diagrams and one worked example. GitHub renders all of them.

Each diagram answers one question. The last section follows a single packet
from the wire to a pixel, which explains the system better than any of the
boxes do.

---

## 1. The whole system

Two sensors produce evidence. One collector normalises it into a shared
schema. One store holds it. One dashboard reads it.

The important property is that **the sensors do not depend on the SIEM**.
Both run standalone, and the IPS has its own dashboard; `soc_core` is an
optional consumer. That is why the emit path is fire-and-forget and why a dead
collector cannot stop a sensor from inspecting traffic.

```mermaid
flowchart LR
    subgraph sensors["Sensors — each runs standalone"]
        direction TB
        IPS["<b>IPS</b><br/>signature IPS<br/>scapy capture, Aho-Corasick"]
        LAB["<b>CLI_lab</b><br/>labctl<br/>Docker vulnerable targets"]
        HP["<b>Honeypot</b><br/>internet-facing VPS"]
    end

    subgraph collect["soc_core — collector"]
        direction TB
        RX["ingest.receiver<br/>TCP 5140, NDJSON"]
        MAP["mappers<br/>ips · labctl · ops"]
        OCSF["OCSF builders<br/>+ attack taxonomy"]
    end

    DB[("SQLite<br/>events · ops_events")]

    subgraph detect["Detection as code"]
        direction TB
        SIGMA["Sigma rules<br/>rules/*.yml"]
        COMPILE["compilers<br/>ips_json · labctl_py · rulepack"]
        THRESH["threshold engine<br/>rate-based findings"]
    end

    UI["Dashboard<br/>Flask 5100 + React"]

    IPS -- "push: siem.emit_detection" --> RX
    LAB -- "push: labctl watch" --> RX
    HP  -. "pull over SSH" .-> MAP
    IPS -- "ips_events.log" --> MAP
    LAB -- "access.log" --> MAP

    RX --> OCSF
    MAP --> OCSF
    OCSF --> DB
    DB --> THRESH --> DB
    SIGMA --> COMPILE
    COMPILE -- "rules.json" --> IPS
    COMPILE -- "signatures.py" --> LAB
    COMPILE -- "rulepack.json" --> SOCD["socd<br/>Rust collector"]
    SOCD --> DB
    DB --> UI

    classDef sensor fill:#e8f1fb,stroke:#5b8dd9,color:#1a3a5c
    classDef core fill:#eef6ee,stroke:#6aa86a,color:#1f3d1f
    classDef store fill:#fdf3e3,stroke:#d9a441,color:#5c4312
    classDef ui fill:#f6eefa,stroke:#a06ac0,color:#3d1f4a
    class IPS,LAB,HP sensor
    class RX,MAP,OCSF,SIGMA,COMPILE,THRESH,SOCD core
    class DB store
    class UI ui
```

---

## 2. Ingest and normalisation

Two routes in, one schema out. Both produce the same OCSF document for the
same event, and that is tested — `tests/test_parity.py` and the shared
`soc_core/ocsf/identity.py`.

The split matters: **the live push path and the log-file path must agree.**
They did not, once. The pushed-event id used four fields against a log format
with one-second resolution, so 20 brute-force attempts from one address
collapsed into 2 rows and the threshold rule never fired.

```mermaid
flowchart TB
    subgraph live["Live push — fire and forget"]
        S1["sensor emits<br/>NDJSON over TCP 5140"]
        S1 --> V["protocol.decode<br/>+ validate"]
        V -->|malformed| REJ["rejected ++<br/>connection survives"]
        V -->|ok| M2E["message_to_event"]
    end

    subgraph file["Log file — replayable"]
        L1["ips_events.log<br/>access.log"]
        L1 --> PARSE["mappers.map_line<br/>regex + timezone"]
        PARSE -->|unparseable time| DROP["dropped and counted<br/><i>never stamped epoch 0</i>"]
        PARSE -->|ok| CLASSIFY
    end

    M2E --> CLASSIFY["taxonomy.classify<br/>attack class + ATT&CK"]
    CLASSIFY --> BUILD["build_http_activity<br/>build_detection_finding"]
    BUILD --> UID["identity.py<br/>content-derived uid"]
    UID --> INS["INSERT OR IGNORE"]
    INS -->|new| STORED["stored ++"]
    INS -->|uid exists| DUP["duplicate ++<br/><i>replay, not loss</i>"]

    STORED --> DB[("events")]
    DUP --> DB

    classDef warn fill:#fdeeee,stroke:#c96a6a,color:#5c1a1a
    class REJ,DROP,DUP warn
```

**Every received message lands in exactly one counter**:
`received = stored + duplicate + rejected`. There is no gap for an event to
disappear into, because for a long time there was one and it swallowed 18 of
every 20 brute-force attempts.

---

## 3. Detection as code

Rules are written once in Sigma and compiled to three targets. The sensors
never parse YAML at runtime — they receive compiled artefacts, and a guard
check fails the build if a rule and its compiled output drift apart.

```mermaid
flowchart LR
    Y["rules/*.yml<br/>Sigma + ATT&CK tags"]
    Y --> VAL["soc-sigma validate<br/>structure · tags · taxonomy"]
    VAL --> TEST["soc-sigma test<br/>positive + negative vectors"]
    TEST --> C{"soc-sigma compile"}

    C -->|"--target ips"| A1["Configurations/rules.json<br/>literal patterns + ports"]
    C -->|"--target labctl"| A2["labctl/generated_signatures.py"]
    C -->|"--target socd"| A3["socd/rulepack.json"]

    A1 --> IPSM["IPS PatternMatcher<br/>Aho-Corasick automaton"]
    A2 --> LABM["labctl telemetry.classify"]
    A3 --> RSM["socd matcher"]

    DBIN[("events")] --> TH["soc-sigma thresholds<br/>sliding window per source"]
    TH --> FIND["Detection Finding<br/>written back to the store"]
    FIND --> DBIN

    classDef gate fill:#fdf3e3,stroke:#d9a441,color:#5c4312
    class VAL,TEST gate
```

The feedback loop at the bottom is deliberate and was a real bug once:
threshold findings are written into the same table they are computed from, so
the query that produces them **must exclude its own output** or each run
counts the last run's findings as new evidence.

---

## 4. Response, and what stops it

Detection and response are separate. A detection is always recorded; whether
it is *enforced* depends on mode, the allowlist and the threshold — and the
dashboard can tell the difference, which is the point of carrying
`action_id` and `disposition_id` on every finding.

```mermaid
flowchart TB
    PKT["packet matches a signature"] --> ALLOW{"source in<br/>ALLOWED_IPS?"}
    ALLOW -->|yes| LOGONLY["log only<br/><i>loopback is always allowlisted</i>"]
    ALLOW -->|no| MODE{"IPS_MODE"}

    MODE -->|alert| LOGONLY
    MODE -->|block| THRESH{"threshold<br/>N hits in window?"}
    THRESH -->|no| LOGONLY
    THRESH -->|yes| GUARD{"live interface<br/>and not confirmed?"}

    GUARD -->|refuse| STOP["refuses to start<br/><i>a persistent firewall rule<br/>against your gateway<br/>is not recoverable</i>"]
    GUARD -->|ok| FW["queue firewall rule<br/>netsh / ipset / iptables<br/>(ipsd: its own nftables table)"]

    FW --> OUT["Detection Finding<br/>action=Denied<br/>disposition=Blocked"]
    LOGONLY --> OUT2["Detection Finding<br/>action=Observed<br/>disposition=Allowed"]
    FW --> UNDO["tools/unblock.py --all<br/>or ipsd unblock --all<br/>reads rules back from<br/>the firewall itself"]

    classDef danger fill:#fdeeee,stroke:#c96a6a,color:#5c1a1a
    classDef safe fill:#eef6ee,stroke:#6aa86a,color:#1f3d1f
    class STOP danger
    class LOGONLY,UNDO safe
```

---

## 5. The honeypot path

Nothing inbound reaches the home network. The SIEM reaches out; the honeypot
holds no credential to anything of yours. That asymmetry is the whole design
— a box built to be attacked must not be able to reach back.

```mermaid
flowchart LR
    subgraph internet["Internet"]
        ATT["scanners · botnets<br/>credential stuffing"]
    end

    subgraph vps["Disposable cloud VPS — nothing of yours on it"]
        LIS["our listener<br/>80 · 443 · 8080 · 445 · 3389"]
        COW["Cowrie, a fake shell<br/>22 · 23 · 2323"]
        IPSD["ipsd, alert only<br/>every port with a rule"]
        HC["health check<br/>every 5 minutes"]
        LOGS["one log disk per sensor"]
        RD["soc-logread<br/>list and read, nothing else"]
    end

    subgraph home["Home, starts every connection"]
        PULL["soc-ingest collect<br/>over SSH"]
        MAPH["mappers: honeypot, cowrie, ips, vps"]
        DBH[("events · sensor health")]
    end

    ATT --> LIS --> LOGS
    ATT --> COW --> LOGS
    ATT -. watched by .-> IPSD --> LOGS
    HC --> LOGS
    PULL -- "files by inode" --> RD --> LOGS
    PULL --> MAPH --> DBH

    classDef danger fill:#fdeeee,stroke:#c96a6a,color:#5c1a1a
    class ATT danger
```

Each sensor has its own account, which can answer connections and not open
one, and its own fixed-size disk. (`ipsd` could send raw packets in block mode
only; see the known limit in RUNBOOK 6b.) Passwords tried at a login are stored as a keyed
code. Those inside a command are removed by pattern, which can miss one.

Usernames tried, commands run and malware URLs fetched all become OCSF
events with the same attack taxonomy as everything else, so one query spans
the lab range and the real internet.

---

## 6. Following one packet all the way through

A single SQL-injection attempt, from the wire to the screen.

### Hop 1 — the wire

```
GET /products?id=1 UNION SELECT password FROM users HTTP/1.1
```

### Hop 2 — the sensor matches it

`IPS/Handling/matcher.py` runs one Aho-Corasick pass over the normalised
payload against all 95 patterns at once. Keyword `union select` hits, port 80
is in the rule's scope, so it returns the rule and the latency it took.

```python
{"name": "SQL Injection (Union Based)", "pattern": "union select", "ports": [80, 3306, 5432, 8080]}
```

### Hop 3 — the sensor decides what to do

The threshold has seen this address once, not five times, so no block. The
finding records `Observed`/`Allowed` — a detection that was *not* enforced,
which is a different fact from one that was.

### Hop 4 — two paths out, one result

| | |
|---|---|
| **push** | `siem.emit_detection` → NDJSON on TCP 5140 |
| **file** | `[ALERT] Detected SQL Injection ...` appended to `ips_events.log` |

Both reach `build_detection_finding` and produce the same document.

### Hop 5 — the OCSF document

```json
{
  "class_uid": 2004, "activity_id": 1, "type_uid": 200401,
  "time": 1796871939123,
  "severity_id": 4,
  "finding_info": {
    "uid": "7d44456918b2c919...",
    "title": "SQL Injection (Union Based)",
    "analytic": {"name": "SQL Injection (Union Based)", "type": "Signature"}
  },
  "attacks": [{
    "technique": {"uid": "T1190", "name": "Exploit Public-Facing Application"},
    "tactic":    {"uid": "TA0001", "name": "Initial Access"}
  }],
  "src_endpoint": {"ip": "203.0.113.9"},
  "action_id": 3, "disposition_id": 1, "is_alert": true,
  "metadata": {"log_provider": "ips", "version": "1.3.0"}
}
```

`type_uid` is `class_uid * 100 + activity_id` — the OCSF rule, implemented in
one place and tested on both the Python and Rust sides.

### Hop 6 — the store

`uid` is derived from the event's content, so re-ingesting the same log file
inserts nothing the second time. Twenty-one indexed columns are projected out
of the document for querying; the full document is kept in `ocsf` for
drill-down.

```
INSERT OR IGNORE INTO events (uid, time_ms, class_uid, ..., ocsf) VALUES (...)
```

### Hop 7 — correlation

The same address appears in `access.log` from CLI_lab within the same 60-second
bucket. `correlate_by_source_ip` finds it in both — the one question neither
sensor can answer alone, and the reason this project exists:

```
203.0.113.9   sensors=ips+labctl   events=49   alerts=49
              classes=sqli,xss,path_traversal,credential_access,...
```

### Hop 8 — the screen

The dashboard reads its aggregates through covering indexes, so those queries
never touch the 887-byte document they do not need. The exceptions are the
list of most requested paths, which has no index, and the IPS's blocks, which
only the document can confirm. The event appears in the live
feed, adds a cell to the ATT&CK matrix under T1190, shades its country on the
choropleth, and adds its address to the correlation list, or to
that address's counts if it is already there.

---

## Where these live

| Diagram | Code |
|---|---|
| System map | `soc_core/`, `IPS/`, `CLI_lab/` |
| Ingest | `soc_core/ingest/`, `soc_core/mappers/`, `soc_core/ocsf/` |
| Detection | `rules/`, `soc_core/detect/` |
| Response | `IPS/Handling/post_detection.py`, `IPS/Configurations/config.py` |
| Honeypot | built, tested in a container, not yet on a VPS |
| Store and queries | `soc_core/store/` |
