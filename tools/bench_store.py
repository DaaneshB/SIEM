"""Store benchmark: the numbers behind the T5 index set.

Run it:

    python tools/bench_store.py              # 50,000 events
    BENCH_N=200000 python tools/bench_store.py

Committed so the figures in docs/plans/T5_plan.md and in the schema comments
can be reproduced and re-checked rather than taken on trust, and so the next
person to change an index can see what it was worth.

Two notes on the generator, both of them mistakes this file made first:

  * The events are real OCSF documents, not flat rows. The store derives
    every indexed column from the document, so a flat dict measures nothing.

  * A small set of source addresses is deliberately seen by BOTH sensors
    inside the same time bucket, because that is the only thing
    `correlate_by_source_ip` returns. The first version tied the sensor and
    the address to the same counter, so every shared address was only ever
    seen by one sensor, the correlation view returned zero groups, and the
    benchmark reported a confident timing for the empty case.

Everything is synthetic and uses RFC 5737 documentation addresses only.
"""

import hashlib
import json
import os
import pathlib
import random
import statistics
import sys
import tempfile
import time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from soc_core.store.sqlite_store import EventStore

random.seed(1337)
CLASSES = ["sql_injection","xss","path_traversal","log4shell","command_injection",
           "php_shell","scanner","recon"]
SOURCES = ["ips","labctl"]
def make(n):
    """Real OCSF HTTP Activity events -- the store derives its columns from
    the document, so a flat dict would measure nothing."""
    base = int(time.time() * 1000) - n * 50
    out = []
    for i in range(n):
        # A small set of attackers that BOTH sensors see inside the same
        # bucket, plus a long tail of one-off sources. Without the overlap,
        # correlate_by_source_ip returns zero groups and any measurement of
        # it is of the empty case -- which is how the first version of this
        # benchmark "measured" the correlation path.
        if i % 11 == 0:
            src = f"198.51.100.{(i // 11) % 20 + 1}"      # shared attackers
        else:
            src = f"192.0.2.{i % 254 + 1}"
        raw = f"GET /index.php?id={i}&q=select+1 HTTP/1.1"
        t = base + i * 50
        # The sensor must vary INDEPENDENTLY of the address, or each shared
        # attacker is only ever seen by one sensor and the correlation view
        # is empty. The first attempt tied both to (i // 11) and so fixed
        # them together -- an arithmetic mistake that produced a benchmark
        # measuring the empty case and reporting it as a timing.
        source = SOURCES[((i // 11) // 20) % 2] if i % 11 == 0 else SOURCES[i % 2]
        uid = hashlib.sha256(f"{source}\0{t}\0{raw}".encode()).hexdigest()[:32]
        out.append({
            "class_uid": 4002, "activity_id": 3, "type_uid": 400203,
            "category_uid": 4, "severity_id": (i % 5) + 1,
            "time": t,
            "metadata": {"uid": uid, "version": "1.3.0",
                         "log_provider": source,
                         "product": {"name": source, "vendor_name": "soc"}},
            "src_endpoint": {"ip": src},
            "dst_endpoint": {"ip": "203.0.113.10", "port": 80 if i % 2 else 8080},
            "http_request": {"http_method": "GET",
                             "url": {"path": f"/index.php", "query_string": f"id={i}"}},
            "http_response": {"code": 200 if i % 5 else 403},
            "enrichments": [{"name": "attack_class",
                             "value": CLASSES[i % len(CLASSES)],
                             "provider": source}],
            "attacks": [{"technique": {"uid": "T1190", "name": "Exploit Public-Facing Application"},
                         "tactic": {"uid": "TA0001", "name": "Initial Access"},
                         "version": "17.1"}],
            "action_id": 2 if i % 7 == 0 else 1,
            "disposition_id": 2 if i % 7 == 0 else 1,
            "is_alert": i % 7 == 0,
            "raw_data": raw,
            "observables": [{"name": "src_endpoint.ip", "type": "IP Address",
                             "type_id": 2, "value": src}],
        })
    return out


def timeit(fn, repeat=5):
    ts=[]
    for _ in range(repeat):
        t=time.perf_counter(); fn(); ts.append(time.perf_counter()-t)
    return min(ts), statistics.median(ts)

N = int(os.environ.get("BENCH_N", "50000"))
events = make(N)
db = tempfile.mktemp(suffix=".db")
store = EventStore(db)

t=time.perf_counter(); res = store.insert_many(events); ingest = time.perf_counter()-t
print(f"ingest            {N:>7} events  {ingest:7.3f}s  {N/ingest:>10,.0f} ev/s  inserted={res.inserted}")

t=time.perf_counter(); store.insert_many(events); re_ingest = time.perf_counter()-t
print(f"re-ingest (dedup) {N:>7} events  {re_ingest:7.3f}s  {N/re_ingest:>10,.0f} ev/s")

for label, fn in [
    ("query page 200",        lambda: store.query(limit=200)),
    ("query filtered",        lambda: store.query(limit=200, attack_class="sql_injection")),
    ("query by src_ip",       lambda: store.query(limit=200, src_ip="192.0.2.5")),
    ("count",                 lambda: store.count()),
    ("stats (no filter)",     lambda: store.stats()),
    ("stats (filtered)",      lambda: store.stats(attack_class="xss")),
    ("stats (one sensor)",    lambda: store.stats(source="ips")),
    ("stats (one sensor, 24h)", lambda: store.stats(
        source="ips", since_ms=max(e["time"] for e in events) - 86_400_000)),
    ("timeline",              lambda: store.timeline()),
    ("distinct attack_class", lambda: store.distinct_values("attack_class")),
    ("attack_matrix",         lambda: store.attack_matrix()),
    ("correlate_by_source_ip",lambda: store.correlate_by_source_ip()),
    ("threshold_candidates",  lambda: store.threshold_candidates()),
    ("sensor_health",         lambda: store.sensor_health()),
    ("newer_than(0)",         lambda: store.newer_than(0)),
]:
    try:
        best, med = timeit(fn)
        print(f"  {label:24} best {best*1000:9.2f} ms   median {med*1000:9.2f} ms")
    except Exception as e:
        print(f"  {label:24} ERROR {type(e).__name__}: {e}")
store.close()
print(f"\ndb size {os.path.getsize(db)/1e6:.1f} MB")
os.unlink(db)
