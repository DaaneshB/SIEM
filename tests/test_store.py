"""Store tests. The idempotency test is the important one."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from soc_core import taxonomy
from soc_core.ingest import protocol, receiver
from soc_core.mappers import ips, labctl
from soc_core.ocsf.constants import Severity
from soc_core.ocsf.detection_finding import build_detection_finding
from soc_core.store import EventStore

SAMPLE_IPS = Path(__file__).resolve().parents[1] / "samples" / "ips_events.log"


def _load(store, sample_ips_log, sample_access_log):
    store.insert_many(ips.map_file(sample_ips_log))
    store.insert_many(labctl.map_file(sample_access_log, target="juice-shop"))


def test_backfill_is_idempotent(store, sample_ips_log, sample_access_log):
    """Re-running a backfill must not change the row count.

    Without deterministic event uids every collector restart doubles the
    event count and every number the dashboard shows becomes false. This is
    the single most common defect in home-built SIEM pipelines.
    """
    _load(store, sample_ips_log, sample_access_log)
    first = store.count()
    _load(store, sample_ips_log, sample_access_log)
    assert store.count() == first == 22


def test_insert_many_reports_duplicates(store, sample_ips_log):
    first = store.insert_many(ips.map_file(sample_ips_log))
    assert (first.inserted, first.already_present, first.collisions) == (10, 0, 0)
    second = store.insert_many(ips.map_file(sample_ips_log))
    assert (second.inserted, second.already_present, second.collisions) == (0, 10, 0)


def test_intra_batch_collision_is_reported_separately(store):
    """DISCOVERED BY RUNNING THE REAL SIMULATORS.

    The NCSA combined format has one-second timestamp resolution and carries no
    request id, so two byte-identical requests in the same second are literally
    indistinguishable in the file -- 1 line in 237 of a real simulator run. Any
    identity derived from line content must collapse them.

    Idempotency is the more important property (a SIEM whose counts grow on
    every restart is lying), so the collapse stays -- but it is reported as a
    collision, never as a routine duplicate. The native emit hook has
    millisecond resolution and does not collide.
    """
    line = ('192.0.2.99 - - [10/Aug/2026:20:19:48 +0000] '
            '"GET /vulnerabilities/sqli/?id=1\' OR \'1\'=\'1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"')
    events = [labctl.map_line(line), labctl.map_line(line)]
    result = store.insert_many(events)
    assert result.read == 2
    assert result.inserted == 1
    assert result.collisions == 1
    assert result.already_present == 0


def test_full_ocsf_document_survives_the_round_trip(store, sample_ips_log):
    store.insert_many(ips.map_file(sample_ips_log))
    event = store.query(limit=1)[0]
    assert event["class_name"] == "Detection Finding"
    assert event["finding_info"]["attacks"][0]["technique"]["uid"]
    assert "raw_data" in event


def test_query_filters(store, sample_ips_log, sample_access_log):
    _load(store, sample_ips_log, sample_access_log)
    assert len(store.query(source="ips")) == 10
    assert len(store.query(source="labctl")) == 12
    assert len(store.query(src_ip="198.51.100.23")) == 10   # 6 IPS + 4 labctl
    assert all(e["severity_id"] >= Severity.HIGH
               for e in store.query(min_severity=Severity.HIGH))
    assert all(e["is_alert"] for e in store.query(alerts_only=True))


def test_query_is_newest_first(store, sample_ips_log):
    store.insert_many(ips.map_file(sample_ips_log))
    times = [e["time"] for e in store.query(limit=50)]
    assert times == sorted(times, reverse=True)


def test_stats_aggregate_across_both_sensors(store, sample_ips_log, sample_access_log):
    _load(store, sample_ips_log, sample_access_log)
    stats = store.stats()
    assert stats["total_events"] == 22
    assert stats["by_source"] == {"labctl": 12, "ips": 10}
    # The headline result: one bucket, both sensors. Before the shared
    # taxonomy these would have been 'SQL Injection (Union Based)' and
    # 'SQL Injection' -- two wedges of the same pie.
    assert stats["by_attack_class"]["sqli"] == 8
    assert "T1190" in stats["by_technique"]


def _request(path, status=200):
    return labctl.map_line(f'198.51.100.7 - - [15/Mar/2026:10:00:00 +0000] '
                           f'"GET {path} HTTP/1.1" {status} 10 "-" "curl/8"')


def test_top_paths_ignore_the_query_string(store):
    """A scanner that varies one parameter must not fill the whole list, and
    a request line with no usable path is not a path."""
    malformed = labctl.map_line('198.51.100.7 - - [15/Mar/2026:10:00:00 +0000] '
                                '"-" 408 0 "-" "-"')
    assert malformed["http_request"]["url"]["path"] == "-"
    store.insert_many([_request(f"/item?id={n}") for n in range(12)]
                      + [_request("/item"), _request("/login", 404),
                         _request("?id=1"), malformed])
    assert store.stats()["top_paths"] == [
        {"path": "/item", "requests": 13, "alerts": 0},
        {"path": "/login", "requests": 1, "alerts": 0},
    ]


def test_top_paths_are_limited_filtered_and_count_alerts(store, sample_ips_log):
    store.insert_many(ips.map_file(sample_ips_log))
    assert store.stats()["top_paths"] == []

    store.insert_many([_request(f"/page{n:02}") for n in range(12)]
                      + [_request("/x?q=1%20UNION%20SELECT%20password")])
    top = store.stats()["top_paths"]
    assert [row["path"] for row in top] == [f"/page{n:02}" for n in range(10)]
    assert store.stats(alerts_only=True)["top_paths"] == [
        {"path": "/x", "requests": 1, "alerts": 1}]


def test_cross_sensor_correlation(store, sample_ips_log, sample_access_log):
    """The payoff: an attacker independently confirmed by both sensors."""
    _load(store, sample_ips_log, sample_access_log)
    rows = {r["src_ip"]: r for r in store.correlate_by_source_ip(window_seconds=60)}

    assert "198.51.100.23" in rows, "sqlmap run should be seen by both sensors"
    sqlmap = rows["198.51.100.23"]
    assert sorted(sqlmap["sources"]) == ["ips", "labctl"]
    assert "sqli" in sqlmap["attack_classes"]

    # 192.0.2.14 is a benign browser session -- one sensor only, no correlation.
    assert "192.0.2.14" not in rows


def _alert(src_ip, time_ms, source="ips", attack="sqli"):
    from soc_core import taxonomy
    from soc_core.ocsf.detection_finding import build_detection_finding

    return build_detection_finding(
        time_ms=time_ms, source=source, src_ip=src_ip, title=attack,
        finding_uid=f"{source}-{src_ip}-{time_ms}", attack=taxonomy.BY_UID[attack])


def test_an_address_correlates_once_however_many_minutes_it_was_seen_in(store):
    """It used to be one row a minute, each with that minute's counts."""
    start = 1796000000000 // 60000 * 60000
    for minute in (0, 1, 5):
        store.insert_many([_alert("203.0.113.7", start + minute * 60000 + n, source)
                           for n, source in enumerate(("ips", "honeypot"))])
    # Both sensors, but never in the same minute.
    store.insert_many([_alert("203.0.113.8", start, "ips"),
                       _alert("203.0.113.8", start + 120000, "honeypot")])
    # Alone in its minute, and still part of what the address did.
    store.insert_many([_alert("203.0.113.7", start + 600000, "ips")])

    rows = store.correlate_by_source_ip()
    assert [(r["src_ip"], r["sensors"], r["events"]) for r in rows] == [
        ("203.0.113.7", 2, 7)]
    assert (rows[0]["first_ms"], rows[0]["last_ms"]) == (start, start + 600000)
    assert store.correlate_by_source_ip(since_ms=start + 300000)[0]["events"] == 3
    assert store.correlate_by_source_ip(since_ms=start + 300001) == []

    # What a threshold rule concluded from one sensor is not a second sensor.
    store.insert_many([_alert("203.0.113.9", start, "ips"),
                       _alert("203.0.113.9", start + 1, "correlation")])
    assert len(store.correlate_by_source_ip()) == 1
    store.insert_many([_alert("203.0.113.10", start + n, source)
                       for n, source in enumerate(("ips", "honeypot"))])
    assert len(store.correlate_by_source_ip()) == 2
    assert len(store.correlate_by_source_ip(limit=1)) == 1


def test_store_survives_reopen(tmp_path, sample_ips_log):
    from soc_core.store import EventStore

    path = str(tmp_path / "persist.db")
    with EventStore(path) as first:
        first.insert_many(ips.map_file(sample_ips_log))
        count = first.count()
    with EventStore(path) as second:
        assert second.count() == count


# ---------------------------------------------------------------------------
# T5: the index set, and the query plans that justify it
# ---------------------------------------------------------------------------

T5_INDEXES = (
    "idx_events_source_alert",
    "idx_events_class",
    "idx_events_attack_matrix",
    "idx_events_correlate",
    "idx_events_facets",
)


def test_the_dashboard_indexes_exist(tmp_path):
    """Each of these was kept because leave-one-out measurement showed it
    paying for itself; the numbers are in soc_core/store/schema.sql. They
    cost 22% of ingest throughput, so a future reader deciding they look
    redundant should see this test and go read why."""
    store = EventStore(str(tmp_path / "idx.db"))
    try:
        names = {row[0] for row in store._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'")}
        for index in T5_INDEXES:
            assert index in names, index
    finally:
        store.close()


def test_an_existing_database_gains_the_indexes_on_open(tmp_path):
    """An existing store picks a new index up next time it is opened.

    Worth pinning, because the alternative design was a migration script and
    this is only safe while every statement in schema.sql is idempotent --
    and because opening no longer replays the schema unconditionally, so
    this property now rests on the `sqlite_master` probe rather than on
    `IF NOT EXISTS` doing the work."""
    path = str(tmp_path / "old.db")
    store = EventStore(path)
    try:
        store._conn.execute("DROP INDEX idx_events_correlate")
        store._conn.commit()
        names = {row[0] for row in store._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'")}
        assert "idx_events_correlate" not in names
    finally:
        store.close()
    reopened = EventStore(path)
    try:
        names = {row[0] for row in reopened._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'")}
        assert "idx_events_correlate" in names
    finally:
        reopened.close()


@pytest.mark.parametrize("sql,expected", [
    ("SELECT source, COUNT(*), SUM(is_alert), MAX(time_ms) FROM events "
     "GROUP BY source", "COVERING INDEX"),
    ("SELECT class_uid, COUNT(*) FROM events GROUP BY class_uid",
     "COVERING INDEX"),
    ("SELECT tactic_uid, technique_uid, attack_class, COUNT(*), "
     "SUM(is_alert), MAX(severity_id) FROM events "
     "WHERE technique_uid IS NOT NULL "
     "GROUP BY tactic_uid, technique_uid, attack_class", "COVERING INDEX"),
    ("SELECT src_ip, time_ms / 60000 AS bucket, COUNT(DISTINCT source), "
     "COUNT(*), SUM(is_alert) FROM events WHERE src_ip IS NOT NULL "
     "GROUP BY src_ip, bucket", "COVERING INDEX"),
])
def test_the_aggregates_are_index_only(tmp_path, sql, expected):
    """"The index exists" is not the property that matters -- "the planner
    uses it without touching the table" is.

    Every row carries the full OCSF document, 887 bytes on average, so an
    aggregate that falls back to a table scan reads 67 MB to count 50,000
    rows. That is the entire reason these indexes are wide enough to cover
    their queries, and a plan that stops saying COVERING is the regression.
    """
    store = EventStore(str(tmp_path / "plan.db"))
    try:
        plan = " ".join(
            row["detail"] for row in
            store._conn.execute("EXPLAIN QUERY PLAN " + sql))
        assert expected in plan, plan
    finally:
        store.close()


@pytest.mark.parametrize("filters", [
    {"source": "honeypot"}, {"since_ms": 1}, {"min_severity": 4},
    {"alerts_only": True}, {"attack_class": "sqli"},
    {"source": "ips", "since_ms": 1, "min_severity": 2},
])
def test_a_filtered_aggregate_never_reads_the_documents(store, filters):
    """One sensor's stats took 8 s at 500,000 events: the planner took the
    index on the filter and read the table for every other column."""
    statements = []
    store._conn.set_trace_callback(statements.append)
    store.stats(**filters)
    store.timeline(**filters)
    store.attack_matrix(**filters)
    store.source_totals(**filters)
    store._conn.set_trace_callback(None)

    # The list of paths is the documented exception.
    statements = [s for s in statements if "http_path" not in s]
    assert len(statements) >= 12
    for sql in statements:
        plan = " ".join(row["detail"] for row in
                        store._conn.execute("EXPLAIN QUERY PLAN " + sql))
        assert "COVERING INDEX idx_events_facets" in plan, (sql, plan)


def test_unfiltered_alert_counts_never_read_the_documents(store):
    statements = []
    store._conn.set_trace_callback(statements.append)
    store.source_totals()
    store.attack_matrix()
    store.stats()
    store._conn.set_trace_callback(None)
    # Of stats() only the counts by kind.
    statements = statements[:2] + [s for s in statements if "'scans'" in s]
    assert len(statements) == 3
    for sql in statements:
        plan = " ".join(row["detail"] for row in
                        store._conn.execute("EXPLAIN QUERY PLAN " + sql))
        assert "COVERING INDEX" in plan, (sql, plan)


# ---------------------------------------------------------------------------
# The overview
# ---------------------------------------------------------------------------

NOW = 1_796_000_000_000
HOUR = 3_600_000


RULE = ("SQL Injection (Union Based)",)


def _ips_line(ago_ms, level, src_ip, attack=RULE[0], port=80):
    at = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime((NOW - ago_ms) / 1000))
    said = "Signature match on inbound packet" if level == "ALERT" else f"Blocked IP: {src_ip}"
    return ips.map_line(f"[{at}.000] [{level}] {said} | SRC_IP: {src_ip} | "
                        f"ATTACK: {attack} | PORT: {port} | RESPONSE_TIME: 0.84ms")


def test_overview_compares_the_window_with_the_one_before(store):
    store.insert_many([
        _ips_line(30 * HOUR, "ALERT", "192.0.2.1"),
        _ips_line(5 * HOUR // 2, "ALERT", "192.0.2.1"),
        _ips_line(3 * HOUR // 2, "ALERT", "192.0.2.1"),
        _ips_line(HOUR // 2, "ALERT", "192.0.2.1"),
        _ips_line(HOUR // 3, "ALERT", "192.0.2.2"),
    ])
    hour = store.overview(3600, now_ms=NOW)
    assert hour["counts"] == {"events": 2, "high": 2, "other": 0, "scans": 0}
    assert hour["previous"] == {"high": 1, "other": 0, "scans": 0}
    assert [row["src_ip"] for row in hour["new_sources"]] == ["192.0.2.2"]
    assert {row["src_ip"] for row in hour["top_sources"]} == {"192.0.2.1", "192.0.2.2"}

    # 30 hours are stored: enough for a day, not for the day before it too.
    day = store.overview(24 * 3600, now_ms=NOW)
    assert day["previous"] is None
    assert [row["src_ip"] for row in day["new_sources"]] == ["192.0.2.2"]
    # Everything stored is inside the window, so nobody can be told to be new.
    assert store.overview(7 * 86_400, now_ms=NOW)["new_sources"] is None
    everything = store.overview(now_ms=NOW)
    assert (everything["previous"], everything["new_sources"]) == (None, None)
    assert everything["counts"]["high"] == 5


def test_overview_counts_only_confirmed_blocks(store):
    alert, block = (_ips_line(HOUR // 2, level, "192.0.2.1") for level in ("ALERT", "BLOCK"))
    # What the IPS decided, sent before the firewall answered.
    pushed = receiver.message_to_event({
        "v": protocol.PROTOCOL_VERSION, "kind": protocol.KIND_IPS_DETECTION,
        "time_ms": NOW - HOUR // 2, "src_ip": "192.0.2.2", "dst_port": 80,
        "rule": {"name": "SQL Injection (Union Based)", "pattern": "union"},
        "payload": "x", "blocked": True})
    store.insert_many([alert, block, pushed])
    store.insert_ops_many([
        {"uid": f"f{ago}", "time_ms": NOW - ago, "source": "ips", "level": "ERROR",
         "kind": kind, "src_ip": "192.0.2.3", "message": "Failed to block",
         "ingested_at_ms": NOW, "raw": ""}
        for ago, kind in ((HOUR // 2, "block_timeout"), (2 * HOUR, "block_failure"))])
    view = store.overview(3600, now_ms=NOW)
    assert view["ips"] == {"detected": 2, "blocked": 1, "addresses_blocked": 1, "failed": 1}
    assert sum(b["ips_detected"] for b in view["timeline"]) == 2
    assert sum(b["ips_blocked"] for b in view["timeline"]) == 1
    assert store.overview(now_ms=NOW)["ips"]["failed"] == 2


def test_a_blocked_attack_is_one_alert(store):
    """The IPS writes an ALERT line and then a BLOCK line for the same hit."""
    alert, block = (_ips_line(ago, level, "192.0.2.1")
                    for ago, level in ((5000, "ALERT"), (4000, "BLOCK")))
    store.insert_many([alert, block])
    assert store.overview(3600, now_ms=NOW)["counts"]["high"] == 1
    assert store.stats()["alert_counts"]["high"] == 1
    assert [e["is_alert"] for e in store.query()] == [False, True]
    assert store.block_line_for(alert) == block
    assert store.block_line_for(block) is None


def test_a_block_line_written_first_answers_an_earlier_hit(store):
    """Within one millisecond only the order of the lines tells."""
    alert, block = (_ips_line(5000, level, "192.0.2.1") for level in ("ALERT", "BLOCK"))
    store.insert_many([block, alert])
    assert store.block_line_for(alert) is None


def test_a_block_is_not_one_more_attempt_for_the_threshold_rules(store):
    store.insert_many([_ips_line(ago, level, "192.0.2.1") for ago, level in (
        (5000, "ALERT"), (4000, "ALERT"), (3000, "BLOCK"))])
    assert len(store.threshold_candidates(field="src_ip")["192.0.2.1"]) == 2


@pytest.mark.parametrize("between,block,found", [
    ((), (3000, "BLOCK", "192.0.2.1"), True),
    ((), (3000, "BLOCK", "192.0.2.2"), False),              # somebody else
    ((), (6000, "BLOCK", "192.0.2.1"), False),              # an earlier hit
    (((4000, "ALERT", "192.0.2.1"),), (3000, "BLOCK", "192.0.2.1"), False),
    (((4000, "ALERT", "192.0.2.2"),), (3000, "BLOCK", "192.0.2.1"), True),
    ((), (3000, "BLOCK", "192.0.2.1", "Log4j"), False),     # another rule
    ((), (3000, "BLOCK", "192.0.2.1", *RULE, 8080), False),
    ((), (-7000, "BLOCK", "192.0.2.1"), False),             # too late
    ((), (5000, "BLOCK", "192.0.2.1"), True),               # the same moment
])
def test_a_block_belongs_to_the_last_alert_before_it(store, between, block, found):
    alert = _ips_line(5000, "ALERT", "192.0.2.1")
    store.insert_many([alert, *(_ips_line(*line) for line in between), _ips_line(*block)])
    assert (store.block_line_for(alert) is not None) is found


def test_blocks_stored_before_the_change_stop_being_alerts(tmp_path):
    path = str(tmp_path / "old.db")
    alert, block = (_ips_line(ago, level, "192.0.2.1")
                    for ago, level in ((5000, "ALERT"), (4000, "BLOCK")))
    pushed = {**block, "metadata": {**block["metadata"], "uid": "pushed"}, "is_alert": True}
    del pushed["raw_data"]                  # a decision, with no log line
    with EventStore(path) as old:
        # Another sensor that blocks: its alerts are its own business.
        other = {**block, "is_alert": True, "metadata": {
            **block["metadata"], "uid": "other", "log_provider": "labctl"}}
        old.insert_many([alert, {**block, "is_alert": True}, pushed, other])
        old._conn.execute("PRAGMA user_version = 1")
        old._conn.commit()
    with EventStore(path) as store:
        assert store.stats()["total_alerts"] == 3
        assert store.get(block["metadata"]["uid"]) == block
        assert store.count() == 4


def test_find_addresses_puts_the_best_match_first(store):
    store.insert_many([_harmless("192.0.2.1", 1000), _ips_line(1000, "ALERT", "192.0.2.10"),
                       _ips_line(1000, "ALERT", "198.51.100.192"),
                       _ips_line(1000, "ALERT", "2001:db8::a")])
    found = store.find_addresses
    assert [r["src_ip"] for r in found("192.0.2.1")] == ["192.0.2.1", "192.0.2.10"]
    assert [r["src_ip"] for r in found("192")] == ["192.0.2.10", "192.0.2.1", "198.51.100.192"]
    assert [r["src_ip"] for r in found("2001:DB8")] == ["2001:db8::a"]
    # Not a pattern: these match themselves only.
    assert found("%") == found("_") == []
    assert len(found("1", limit=2)) == 2


def test_overview_puts_an_event_on_the_edge_in_one_period(store):
    """None is counted twice and none is lost between the two hours."""
    store.insert_many([_ips_line(ago, "ALERT", ip) for ip, ago in [
        ("192.0.2.1", HOUR), ("192.0.2.2", HOUR + 1000),
        ("192.0.2.3", 2 * HOUR), ("192.0.2.4", 2 * HOUR + 1000)]])
    view = store.overview(3600, now_ms=NOW)
    assert (view["counts"]["high"], view["previous"]["high"]) == (1, 2)
    assert [row["src_ip"] for row in view["new_sources"]] == ["192.0.2.1"]


def test_overview_does_not_compare_with_a_period_nobody_recorded(store):
    """Old samples in the store do not make yesterday a quiet day."""
    store.insert_many([_ips_line(900 * HOUR, "ALERT", "192.0.2.1"),
                       _ips_line(1000, "ALERT", "192.0.2.1")])
    assert store.overview(3600, now_ms=NOW)["previous"] is None


def _finding(src_ip, attack, severity, i=0, ago_ms=1000, source="honeypot"):
    return build_detection_finding(
        time_ms=NOW - ago_ms - 1000 * i, finding_uid=f"{src_ip}{attack}{i}",
        title=attack, severity_id=severity, source=source, src_ip=src_ip,
        attack=taxonomy.BY_UID[attack])


def _harmless(src_ip, ago_ms):
    at = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime((NOW - ago_ms) / 1000))
    return labctl.map_line(f'{src_ip} - - [{at}] "GET / HTTP/1.1" 200 5 "-" "Mozilla/5.0"')


def test_overview_ranks_attackers_and_leaves_the_harmless_out(store):
    store.insert_many([
        _ips_line(90 * HOUR, "ALERT", "192.0.2.99"),
        _harmless("192.0.2.98", 3 * HOUR // 2), _harmless("192.0.2.50", 60_000),
        _finding(None, "xss", 4),
        *(_finding("192.0.2.1", "scanner", 2, i) for i in range(5)),
        _finding("192.0.2.2", "xss", 4),
        *(_finding("192.0.2.3", "xss", 3, i) for i in range(2)),
        *(_finding(f"198.51.100.{i}", "scanner", 2) for i in range(12)),
        _ips_line(5000, "ALERT", "192.0.2.4"), _ips_line(7000, "ALERT", "192.0.2.4"),
        _ips_line(4000, "BLOCK", "192.0.2.4")])
    view = store.overview(3600, now_ms=NOW)
    top = view["top_sources"]
    assert [row["src_ip"] for row in top[:4]] == [
        "192.0.2.4", "192.0.2.2", "192.0.2.1", "192.0.2.3"]
    assert top[2] == {"src_ip": "192.0.2.1", "events": 5, "alerts": 5, "high": 0, "total": 16,
                      "first_ms": NOW - 5000}
    assert len(top) == 10
    # A harmless address is no attacker, but it is new.
    assert view["new_sources"][0]["total"] == 17
    assert view["previous"] == {"high": 0, "other": 0, "scans": 0}
    assert view["ips"] == {"detected": 2, "blocked": 1, "addresses_blocked": 1, "failed": 0}
    assert view["counts"] == {"events": 25, "high": 4, "other": 2, "scans": 17}


@pytest.mark.parametrize("window", [3600, 86_400, 7 * 86_400, 30 * 86_400, None])
def test_overview_bars_cover_the_window_and_add_up(store, window):
    """A quiet hour is an empty bar, and a clock that is ahead or years
    behind neither breaks the chart nor makes it endless."""
    empty = store.overview(window, now_ms=NOW)
    assert empty["counts"]["events"] == 0 and empty["timeline"]
    store.insert_many([_ips_line(-9 * HOUR, "ALERT", "192.0.2.1")])
    assert store.overview(window, now_ms=NOW)["timeline"][-1]["high"] == 1
    store.insert_many([_ips_line(ago, "ALERT", "192.0.2.1")
                       for ago in (1000, HOUR // 2, 20 * HOUR, 9 * 365 * 24 * HOUR)])
    view = store.overview(window, now_ms=NOW)
    bars, step = view["timeline"], view["bucket_seconds"] * 1000
    assert len(bars) <= store.MAX_CHART_BUCKETS + 2
    assert [b["bucket_ms"] for b in bars] == [bars[0]["bucket_ms"] + i * step
                                              for i in range(len(bars))]
    assert bars[-1]["bucket_ms"] <= NOW < bars[-1]["bucket_ms"] + step
    for kind in ("high", "other", "scans"):
        assert sum(b[kind] for b in bars) == view["counts"][kind]


def test_overview_and_stats_count_alerts_alike(store, sample_ips_log, sample_access_log):
    _load(store, sample_ips_log, sample_access_log)
    view, stats = store.overview(), store.stats()
    assert view["counts"] == {"events": stats["total_events"], **stats["alert_counts"]}


# ---------------------------------------------------------------------------
# Opening the store: schema versioning
#
# `__init__` used to run `executescript(schema.sql)` and `commit()` every
# single time, which is a write transaction on every open -- measured at
# 2.53 ms against 0.013 ms for a bare `sqlite3.connect`, and under WAL it
# serialises against the ingest writer.
# ---------------------------------------------------------------------------

def _statements_during_open(monkeypatch, path, **kwargs):
    """Every SQL statement an `EventStore(path)` executes while opening.

    A trace callback on the connection, which is the only way to assert
    "the schema was not written" rather than inferring it from a timing.
    """
    import sqlite3 as _sqlite3

    from soc_core.store import sqlite_store

    seen: list[str] = []
    real_connect = _sqlite3.connect

    def connect(*args, **kw):
        conn = real_connect(*args, **kw)
        conn.set_trace_callback(seen.append)
        return conn

    monkeypatch.setattr(sqlite_store.sqlite3, "connect", connect)
    store = sqlite_store.EventStore(path, **kwargs)
    store.close()
    monkeypatch.undo()
    return seen


def test_opening_an_up_to_date_store_does_not_write_anything(tmp_path, monkeypatch):
    """The fix. A reopen of a current store must take no write transaction.

    Measured at 50,000 events, best of 50: 2.164 ms per open before,
    0.124 ms after, against 0.011 ms for a bare `sqlite3.connect`.
    """
    from soc_core.store.sqlite_store import SCHEMA_VERSION, EventStore

    path = str(tmp_path / "versioned.db")
    first = _statements_during_open(monkeypatch, path)
    assert any("CREATE TABLE" in s.upper() for s in first), (
        "a fresh database still has to be created")

    again = _statements_during_open(monkeypatch, path)
    assert not [s for s in again if "CREATE" in s.upper()], (
        f"the schema was replayed on reopen: {again}")

    store = EventStore(path)
    try:
        assert store.schema_version() == SCHEMA_VERSION
        assert store.schema_applied is False
    finally:
        store.close()


def test_a_read_only_consumer_can_refuse_to_touch_the_schema(tmp_path, monkeypatch):
    """`apply_schema=False` for a consumer that must never take a write
    lock. A missing table then surfaces as the query failing, which is
    honest, rather than as a reader quietly becoming a writer."""
    import sqlite3

    from soc_core.store.sqlite_store import EventStore

    path = str(tmp_path / "readonly.db")
    statements = _statements_during_open(monkeypatch, path, apply_schema=False)
    assert not [s for s in statements if "CREATE" in s.upper()]

    store = EventStore(path, apply_schema=False)
    try:
        assert store.schema_applied is False
        with pytest.raises(sqlite3.OperationalError):
            store.count()
    finally:
        store.close()

    # And it still refuses on a database that merely needs an upgrade.
    EventStore(path).close()
    store = EventStore(path, apply_schema=False)
    try:
        store._conn.execute("PRAGMA user_version = 0")
        store._conn.commit()
    finally:
        store.close()
    assert not [s for s in _statements_during_open(
        monkeypatch, path, apply_schema=False) if "CREATE" in s.upper()]


def test_an_unversioned_database_is_upgraded_and_stamped(tmp_path):
    """Every store written before `user_version` existed reports 0.

    That is not an unknown schema: it is exactly the schema.sql baseline of
    the generation where versioning was introduced, because the strategy
    then was replaying `CREATE ... IF NOT EXISTS` on every open. So it is
    brought up to date and stamped, not rebuilt from scratch and not left
    unversioned forever.
    """
    from soc_core.store.sqlite_store import SCHEMA_VERSION, EventStore

    path = str(tmp_path / "unversioned.db")
    store = EventStore(path)
    try:
        store.insert_many(ips.map_file(str(SAMPLE_IPS)))
        rows = store.count()
        # Rewind it to exactly what a pre-versioning store looks like: the
        # schema present, no version stamp, and one index never built.
        store._conn.execute("DROP INDEX idx_events_correlate")
        store._conn.execute("PRAGMA user_version = 0")
        store._conn.commit()
        assert store.schema_version() == 0
    finally:
        store.close()

    reopened = EventStore(path)
    try:
        assert reopened.schema_applied is True
        assert reopened.schema_version() == SCHEMA_VERSION
        assert reopened.count() == rows, "the data was not preserved"
        names = {r[0] for r in reopened._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'")}
        assert "idx_events_correlate" in names
    finally:
        reopened.close()


def test_a_new_column_reaches_a_fresh_and_an_existing_database(tmp_path, monkeypatch):
    """The gap `CREATE ... IF NOT EXISTS` on every open leaves open.

    The replay is additive: a new table or index is picked up, and a new
    *column* is silently skipped, because the CREATE TABLE is a no-op once
    the table exists. So the column would exist on a fresh database and not
    on anyone's existing one, with every read of it returning NULL and
    nothing erroring. This drives the real mechanism -- schema.sql for the
    fresh path, `_MIGRATIONS` against a bumped SCHEMA_VERSION for the
    upgrade path -- and asserts both ends agree.
    """
    from soc_core.store import sqlite_store
    from soc_core.store.sqlite_store import EventStore

    existing = str(tmp_path / "existing.db")
    EventStore(existing).close()            # a database at the current version
    newer = sqlite_store.SCHEMA_VERSION + 1

    schema = sqlite_store._SCHEMA_PATH.read_text(encoding="utf-8").replace(
        "    ocsf            TEXT    NOT NULL\n",
        "    ocsf            TEXT    NOT NULL,\n"
        "    sensor_zone     TEXT\n",
    )
    patched = tmp_path / "schema_v2.sql"
    patched.write_text(schema, encoding="utf-8")

    monkeypatch.setattr(sqlite_store, "_SCHEMA_PATH", patched)
    monkeypatch.setattr(sqlite_store, "SCHEMA_VERSION", newer)
    monkeypatch.setattr(sqlite_store, "_MIGRATIONS", {
        newer: ("ALTER TABLE events ADD COLUMN sensor_zone TEXT",),
    })

    def columns(path):
        store = EventStore(path)
        try:
            return {r[1] for r in store._conn.execute("PRAGMA table_info(events)")}
        finally:
            store.close()

    assert "sensor_zone" in columns(str(tmp_path / "fresh.db")), (
        "a fresh database must get the column from schema.sql")
    assert "sensor_zone" in columns(existing), (
        "an existing database must get the column from the migration -- "
        "replaying CREATE TABLE IF NOT EXISTS cannot add it")

    store = EventStore(existing)
    try:
        assert store.schema_version() == newer
    finally:
        store.close()


# ---------------------------------------------------------------------------
# threshold_candidates: bounds, and the plan
# ---------------------------------------------------------------------------

def _brute_force_event(src_ip, time_ms):
    """One stored-shape event the threshold query will match."""
    from soc_core.ocsf.detection_finding import build_detection_finding

    return build_detection_finding(
        time_ms=time_ms,
        finding_uid=f"{src_ip}-{time_ms}",
        title="login attempt",
        attack=taxonomy.get("brute_force"),
        src_ip=src_ip,
        dst_port=22,
        source="labctl",
    )


NOW_MS = 1796000000000          # 2026-12-04T13:33:20Z, inside the clamp range


def test_the_lookback_keeps_the_sliding_window_intact(store):
    """The bound is a time window, never a bucketed count.

    The docstring's own argument: 7 events at :59 plus 7 at :01 is 14 inside
    one minute, and two quiet buckets to a GROUP BY. Bounding the scan must
    not quietly turn it into that.
    """
    edge = NOW_MS - (NOW_MS % 60_000)          # a minute boundary
    times = ([edge - 1000 + i for i in range(7)]           # :59
             + [edge + 1000 + i for i in range(7)])        # :01
    store.insert_many(_brute_force_event("198.51.100.7", t) for t in times)

    got = store.threshold_candidates(field="src_ip", attack_class="brute_force")
    assert sorted(got["198.51.100.7"]) == sorted(times), (
        "individual timestamps must survive the bound, or the sliding "
        "window degrades to a bucketed count")


def test_history_older_than_the_lookback_is_not_rescanned(store):
    """It used to materialise every timestamp for every matching group with
    no time bound at all, re-scanning all history on each evaluation.

    Measured on 200,000 events spread over 7 days, best of 7:
    68.20 ms and 8.06 MB peak for 200,000 timestamps, against 10.60 ms and
    1.16 MB for the 28,572 inside a one-day lookback.
    """
    recent = [NOW_MS + i * 1000 for i in range(5)]
    ancient = [NOW_MS - 10 * 86_400_000 + i * 1000 for i in range(5)]
    store.insert_many(
        _brute_force_event("198.51.100.8", t) for t in recent + ancient)

    got = store.threshold_candidates(field="src_ip", attack_class="brute_force")
    assert sorted(got["198.51.100.8"]) == sorted(recent)

    wide = store.threshold_candidates(
        field="src_ip", attack_class="brute_force",
        lookback_seconds=30 * 86_400)
    assert sorted(wide["198.51.100.8"]) == sorted(recent + ancient), (
        "the bound must be a parameter, not a ceiling on what can be asked")


def test_the_lookback_is_anchored_on_event_time_not_the_wall_clock(store):
    """`evaluate_threshold` promises a backfill of yesterday's logs gives
    the same answer as having watched them live. An anchor on `time.time()`
    would break that: a backfill of a week-old log would return nothing."""
    old = [NOW_MS - 30 * 86_400_000 + i * 1000 for i in range(6)]
    store.insert_many(_brute_force_event("198.51.100.9", t) for t in old)

    got = store.threshold_candidates(field="src_ip", attack_class="brute_force")
    assert sorted(got["198.51.100.9"]) == sorted(old)


def test_a_clamped_timestamp_does_not_move_the_threshold_window(store):
    """The two fixes meet here.

    The lookback is anchored on the newest event in scope, so one event
    claiming a time far in the future would slide the window past every
    real one and silently empty the detection's input. `validate()` is what
    stops that: a time outside the believable range is clamped to the
    boundary and flagged rather than stored as given.
    """
    from soc_core.ocsf import base

    real = [NOW_MS + i * 1000 for i in range(6)]
    store.insert_many(_brute_force_event("198.51.100.10", t) for t in real)
    skewed = _brute_force_event("198.51.100.10", 1796000000)   # seconds, not ms
    assert [e for e in skewed["enrichments"] if e["name"] == base.TIME_FLAG]
    store.insert(skewed)

    got = store.threshold_candidates(field="src_ip", attack_class="brute_force")
    assert set(real) <= set(got["198.51.100.10"]), (
        "one event with an unbelievable time emptied the detection's input")


def test_reaching_the_row_cap_is_logged(store, caplog):
    """A silently truncated detection input is a detection gap, so the cap
    says so rather than returning a confident short answer."""
    import logging

    times = [NOW_MS + i * 1000 for i in range(10)]
    store.insert_many(_brute_force_event("198.51.100.11", t) for t in times)

    with caplog.at_level(logging.WARNING, logger="soc_core.store.sqlite_store"):
        got = store.threshold_candidates(
            field="src_ip", attack_class="brute_force", max_rows=4)
    # The one group was only partly read, so it is dropped rather than
    # evaluated as though 4 of its 10 events were all of them.
    assert got == {}
    assert any("hit the 4-row cap" in r.getMessage() and "dropped" in r.getMessage()
               for r in caplog.records)


def test_the_row_cap_keeps_whole_groups_it_finished(store):
    first = [NOW_MS + i * 1000 for i in range(3)]
    second = [NOW_MS + i * 1000 for i in range(10)]
    store.insert_many(_brute_force_event("198.51.100.11", t) for t in first)
    store.insert_many(_brute_force_event("198.51.100.12", t) for t in second)
    got = store.threshold_candidates(
        field="src_ip", attack_class="brute_force", max_rows=5)
    assert got == {"198.51.100.11": first}


def test_the_threshold_query_uses_the_covering_index(tmp_path):
    """The plan the index set exists for.

    `idx_events_correlate` is (src_ip, time_ms, source, is_alert,
    attack_class) -- every column this query selects, filters on and orders
    by. Left to itself the planner took `idx_events_attack_time` and added
    `USE TEMP B-TREE FOR ORDER BY`: a non-covering index plus a sort, so it
    read the 887-byte OCSF document the covering indexes exist to avoid.
    Measured at 50,000 events, best of 5: 6.93 ms to 3.65 ms.
    """
    store = EventStore(str(tmp_path / "plan.db"))
    try:
        clauses = ["src_ip IS NOT NULL", "source != 'correlation'",
                   "attack_class = :attack_class", "time_ms >= :since_ms"]
        sql = store._threshold_sql("src_ip", clauses)
        plan = " | ".join(
            row["detail"] for row in store._conn.execute(
                "EXPLAIN QUERY PLAN " + sql,
                {"attack_class": "brute_force", "since_ms": 0}))
        assert "COVERING INDEX idx_events_correlate" in plan, plan
        assert "TEMP B-TREE" not in plan, plan
    finally:
        store.close()


def test_a_sensor_dropping_packets_is_not_healthy(tmp_path):
    """A sensor shedding packets is inspecting less traffic than arrives --
    a silent detection gap. It used to report `healthy`, because the only
    signal it emits for that (a WARNING line) was discarded by both mappers,
    and `sensor_health` degraded only on block failures."""
    import time

    from soc_core.store import EventStore

    now_ms = int(time.time() * 1000)
    with EventStore(str(tmp_path / "health.db")) as store:
        store.insert_ops_many([
            {"uid": "a", "time_ms": now_ms, "source": "ips", "level": "INFO",
             "kind": "startup", "src_ip": None, "message": "IPS started",
             "ingested_at_ms": now_ms, "raw": "x"},
            {"uid": "b", "time_ms": now_ms, "source": "ips",
             "level": "WARNING", "kind": "packet_drop", "src_ip": None,
             "message": "dropped 4812 packet(s)", "ingested_at_ms": now_ms,
             "raw": "y"},
        ])
        health = {h["sensor"]: h for h in store.sensor_health()}

    assert health["ips"]["packet_drops"] == 1
    assert health["ips"]["status"] == "degraded", (
        "a sensor dropping packets reported as healthy")


@pytest.mark.parametrize("kind,level,age_hours,status", [
    ("packet_drop", "WARNING", 1, "degraded"),
    ("packet_drop", "WARNING", 25, "healthy"),
    ("block_failure", "ERROR", 1, "degraded"),
    ("block_failure", "ERROR", 25, "healthy"),
    ("health", "WARNING", 1, "degraded"),
    ("health", "WARNING", 25, "healthy"),
    ("check", "WARNING", 0, "degraded"),
    ("check", "ERROR", 0, "down"),
])
def test_losses_degrade_a_sensor_and_wear_off(tmp_path, kind, level, age_hours, status):
    """`down` means it does not work. A sensor that lost a packet does, and
    one that lost a packet last week has nothing wrong with it now."""
    now_ms = int(time.time() * 1000)
    row = {"source": "ips", "src_ip": None, "ingested_at_ms": now_ms, "raw": ""}
    with EventStore(str(tmp_path / "health.db")) as store:
        # Something recent, so neither `stale` nor `quiet` gets in the way.
        store.insert_ops_many([
            {**row, "uid": "a", "time_ms": now_ms - 60_000, "level": "INFO",
             "kind": "health", "message": "Health: ok"},
            {**row, "uid": "b", "time_ms": now_ms - age_hours * 3_600_000, "level": level,
             "kind": kind, "message": "lost 1"}])
        health = {h["sensor"]: h for h in store.sensor_health()}
    assert health["ips"]["status"] == status
    if status == "degraded":
        assert health["ips"]["detail"] == "lost 1", "it has to say why"


def test_an_event_without_a_uid_gets_a_deterministic_one(tmp_path):
    """The fallback used to be `f"noraw-{time}-{id(event)}"` -- a memory
    address. The same event mapped twice got two different primary keys, so
    re-ingesting a log duplicated all of it.

    Nothing reached it while every producer remembered to set metadata.uid.
    The honeypot mapper did not, and the fallback turned a missing field
    into silent duplication rather than an error. `id()` is also reused
    after collection, so two different events could collide as easily as one
    could split.
    """
    from soc_core.store.sqlite_store import _extract

    def event():
        return {
            "class_uid": 2004, "type_uid": 200401, "activity_id": 1,
            "severity_id": 3, "time": 1796000000000,
            "metadata": {"log_provider": "test"},
            "src_endpoint": {"ip": "198.51.100.5"},
        }

    first = _extract(event())["uid"]
    second = _extract(event())["uid"]
    assert first == second, "the same event produced two different ids"
    assert "noraw" not in first

    different = event()
    different["time"] = 1796000009999
    assert _extract(different)["uid"] != first


def test_a_future_dated_event_cannot_empty_the_threshold_window(tmp_path):
    """The interaction that neither fix saw on its own.

    `TIME_MAX_SKEW_MS` and `DEFAULT_THRESHOLD_LOOKBACK_SECONDS` were written
    in the same change and were the same 24 hours. The window is anchored on
    the newest event time, so one record clamped to `now + 24h` moved it to
    [now, now+24h] -- which by construction holds no real event. 25 brute
    force events plus one record dated 2100 and the rule reported nothing,
    silently, exit 0.

    Both halves are asserted: the constants must stay far apart, AND the
    anchor must refuse to move into the future regardless of them. A
    constant chosen to be smaller than another constant is not a guarantee.
    """
    import time as _time
    from soc_core.ocsf.base import TIME_MAX_SKEW_MS
    from soc_core.ocsf.detection_finding import build_detection_finding
    from soc_core import taxonomy

    lookback_ms = EventStore.DEFAULT_THRESHOLD_LOOKBACK_SECONDS * 1000
    assert TIME_MAX_SKEW_MS * 10 < lookback_ms, (
        f"a clamped future event can reach {TIME_MAX_SKEW_MS}ms ahead while "
        f"the threshold window is only {lookback_ms}ms wide; one such event "
        f"moves the window off every real one")

    attack = taxonomy.BY_UID["brute_force"]

    def event(ip: str, when: int) -> dict:
        return build_detection_finding(
            time_ms=when, finding_uid=f"{ip}-{when}", title="x", attack=attack,
            src_ip=ip, payload="y", severity_id=attack.severity_id,
            source="honeypot")

    now = int(_time.time() * 1000)
    with EventStore(str(tmp_path / "poison.db")) as store:
        store.insert_many([event("10.0.0.9", now - i * 1000) for i in range(25)])
        before = store.threshold_candidates(field="src_ip",
                                            attack_class="brute_force")
        assert len(before["10.0.0.9"]) == 25

        # One record claiming the year 2100, from a host the pull
        # transport's own threat model assumes is compromised.
        store.insert_many([event("203.0.113.7", 4_102_444_800_000)])

        after = store.threshold_candidates(field="src_ip",
                                           attack_class="brute_force")
        assert len(after.get("10.0.0.9", [])) == 25, (
            "one future-dated record emptied the detection window: "
            f"{ {k: len(v) for k, v in after.items()} }")


def test_a_newer_database_is_refused_rather_than_stamped_backwards(tmp_path):
    """Any mismatch used to mean "write", including a *higher* version, and
    the write ended with an unconditional stamp to SCHEMA_VERSION -- logged
    as an upgrade. Harmless while _MIGRATIONS is empty; the moment it is
    not, an old binary re-stamps a new store and the next new binary
    re-runs migrations against an already-migrated database."""
    from soc_core.store.sqlite_store import SCHEMA_VERSION, SchemaVersionError

    path = tmp_path / "future.db"
    with EventStore(str(path)):
        pass
    import sqlite3
    conn = sqlite3.connect(str(path))
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 6}")
    conn.commit()
    conn.close()

    with pytest.raises(SchemaVersionError):
        EventStore(str(path))

    conn = sqlite3.connect(str(path))
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION + 6, \
        "the store was stamped backwards anyway"
    conn.close()


def test_a_comment_in_the_schema_cannot_invent_an_object():
    """The probe's object list is parsed out of schema.sql, whose prose
    discusses the syntax being matched. One reflowed comment line injected
    a phantom object that can never exist, so every open reported "not
    current" and the full write transaction came back silently."""
    from soc_core.store.sqlite_store import _declared_schema_objects

    sql = (
        "-- additive: CREATE TABLE IF NOT EXISTS is a no-op when it exists\n"
        "CREATE TABLE IF NOT EXISTS events (id INTEGER);\n"
        "CREATE INDEX IF NOT EXISTS idx_real ON events(id);  -- CREATE INDEX IF NOT EXISTS idx_ghost\n"
    )
    assert _declared_schema_objects(sql) == {"events", "idx_real"}


def test_a_time_range_limits_the_health_counts_and_nothing_else(tmp_path):
    """One of everything two hours ago, one a minute ago."""
    from soc_core import taxonomy
    from soc_core.ocsf.detection_finding import build_detection_finding

    now_ms = int(time.time() * 1000)
    ages = {"old": 7_200_000, "new": 60_000}
    kinds = {"startup": "INFO", "packet_drop": "WARNING", "block_failure": "ERROR"}
    with EventStore(str(tmp_path / "health.db")) as store:
        store.insert_ops_many(
            {"uid": f"{source}-{age}-{kind}", "time_ms": now_ms - ms, "source": source,
             "level": level, "kind": kind, "src_ip": None, "message": f"{kind} {age}",
             "ingested_at_ms": now_ms, "raw": ""}
            for age, ms in ages.items()
            for source, kind, level in [
                *(("ips", kind, level) for kind, level in kinds.items()),
                ("cowrie", "check", "INFO")])
        store.insert_many(
            build_detection_finding(
                time_ms=now_ms - ms, finding_uid=age, title="login", dst_port=22,
                source="honeypot", src_ip="203.0.113.5",
                attack=taxonomy.BY_UID["brute_force"])
            for age, ms in ages.items())

        def health(since_ms):
            return {h["sensor"]: h for h in store.sensor_health(since_ms=since_ms)}

        whole, hour, none = health(None), health(now_ms - 3_600_000), health(now_ms + 1)

    for counts, n in ((whole, 2), (hour, 1), (none, 0)):
        ips, cowrie = counts["ips"], counts["cowrie"]
        assert {ips[key] for key in (
            "errors", "block_failures", "packet_drops", "restarts")} == {n}
        assert ips["ops_events"] == 3 * n
        assert (cowrie["events"], cowrie["alerts"]) == (n, n)
        for sensor, entry in counts.items():
            for key in ("status", "detail", "last_event_ms", "last_ops_ms"):
                assert entry[key] == whole[sensor][key], (sensor, key)
    assert whole["ips"]["status"] == "degraded"


def test_health_names_every_loss_and_no_threshold_rule(store):
    now_ms = int(time.time() * 1000)
    row = {"source": "ips", "src_ip": None, "ingested_at_ms": now_ms, "raw": ""}
    store.insert_ops_many([
        {**row, "uid": "a", "time_ms": now_ms - 9000, "level": "WARNING",
         "kind": "packet_drop", "message": "dropped 4"},
        {**row, "uid": "b", "time_ms": now_ms - 1000, "level": "ERROR",
         "kind": "block_failure", "message": "Failed to block"}])
    store.insert_many([_finding("192.0.2.1", "scanner", 4, source="correlation")])
    sensor, = store.sensor_health()
    assert (sensor["status"], sensor["detail"]) == ("degraded", "Failed to block; dropped 4")


# --------------------------------------------------------------------------
# The Attackers page, and the events behind a bar of a chart
# --------------------------------------------------------------------------

def test_attackers_lists_who_caused_an_alert_and_when(store):
    now = int(time.time() * 1000)
    hour = 3_600_000
    store.insert_many([
        _alert("192.0.2.1", now - hour, "ips"), _alert("192.0.2.1", now - 1, "honeypot"),
        _alert("192.0.2.2", now - 3 * hour, "ips"), _alert("192.0.2.2", now - 2 * hour, "ips"),
        _alert("192.0.2.2", now + hour, "ips"),              # a clock that is ahead
        _alert("192.0.2.2", now - hour, "correlation"),      # an alert, not a sensor
        {**_alert("192.0.2.3", now - 5, "labctl"), "is_alert": False},
        _alert("192.0.2.4", now - 30 * hour, "ips"),
    ])
    found = store.attackers(since_ms=now - 24 * hour, now_ms=now)
    assert (found["total"], found["several"]) == (2, 1)
    first, second = found["attackers"]
    assert (first["src_ip"], first["sources"]) == ("192.0.2.1", ["honeypot", "ips"])
    assert (second["sources"], second["events"], second["alerts"]) == (["ips"], 4, 4)
    for row in found["attackers"]:
        assert len(row["activity"]) == store.ACTIVITY_BARS
        assert sum(bar["alerts"] for bar in row["activity"]) == row["alerts"]
        assert sum(bar["high"] for bar in row["activity"]) == row["high"]
    assert second["activity"][-1]["alerts"] == 1

    def order(sort):
        return [r["src_ip"] for r in store.attackers(now - 24 * hour, sort)["attackers"]]
    assert order("last") == ["192.0.2.2", "192.0.2.1"]
    assert order("high") == ["192.0.2.2", "192.0.2.1"]
    # The same numbers as on Overview.
    top = {r["src_ip"]: r["alerts"] for r in store.overview(24 * 3600, now_ms=now)["top_sources"]}
    assert top == {r["src_ip"]: r["alerts"] for r in found["attackers"]}
    # Everything stored, and still the real totals when the list is cut.
    everything = store.attackers(limit=1)
    assert (everything["total"], len(everything["attackers"])) == (3, 1)


def test_attackers_of_an_empty_store(store):
    assert store.attackers()["attackers"] == []
    assert store.activity("honeypot")["timeline"][0]["events"] == 0


def test_attackers_among_some_addresses(store):
    store.insert_many([_ips_line(1000, "ALERT", f"192.0.2.{n}") for n in range(1, 4)])
    found = store.attackers(among=["192.0.2.1", "192.0.2.3", "192.0.2.9"])
    assert found["total"] == 2
    assert {r["src_ip"] for r in found["attackers"]} == {"192.0.2.1", "192.0.2.3"}
    assert store.attackers(among=[])["attackers"] == []


def test_activity_is_one_sensors_with_its_quiet_hours(store):
    store.insert_many([
        _finding("192.0.2.1", "scanner", 3, ago_ms=HOUR + 60_000),   # just outside
        _finding("192.0.2.1", "scanner", 3, ago_ms=30 * 60_000),
        _finding("192.0.2.1", "brute_force", 3),
        _finding("192.0.2.2", "sqli", 4, ago_ms=-HOUR),              # a clock that is ahead
        _finding("192.0.2.3", "sqli", 4, source="labctl")])
    found = store.activity("honeypot", 3600, now_ms=NOW)
    bars = found["timeline"]
    assert (found["since_ms"], found["bucket_seconds"], len(bars)) == (NOW - HOUR, 60, 61)
    assert [sum(bar[k] for bar in bars) for k in ("events", "high", "other", "scans")] == [3, 1, 1, 1]
    assert bars[-1]["high"] == 1
    # All time begins at the first event of this sensor.
    everything = store.activity("honeypot", now_ms=NOW)
    assert everything["since_ms"] == NOW - HOUR - 60_000
    assert sum(bar["events"] for bar in everything["timeline"]) == 4


def test_an_attacker_shows_its_last_confirmed_block(store):
    lines = [_ips_line(9000, "ALERT", "192.0.2.1"), _ips_line(8900, "BLOCK", "192.0.2.1"),
             _ips_line(5000, "ALERT", "192.0.2.2")]
    # Pushed to the collector: what the IPS decided, not what the firewall did.
    pushed = {k: v for k, v in _ips_line(4000, "BLOCK", "192.0.2.2").items() if k != "raw_data"}
    store.insert_many([*lines, {**pushed, "is_alert": True}])
    blocks = {r["src_ip"]: r["last_block_ms"] for r in store.attackers()["attackers"]}
    assert blocks == {"192.0.2.1": lines[1]["time"], "192.0.2.2": None}
    # The same lines are what a click on the "blocked" chart lists.
    assert [e["metadata"]["uid"] for e in store.query(blocks_only=True)] == [
        lines[1]["metadata"]["uid"]]


def test_a_period_includes_both_of_its_ends(store):
    store.insert_many([_alert("192.0.2.1", at, "ips") for at in (
        NOW - 9001, NOW - 9000, NOW - 8001, NOW - 8000)])
    found = store.query(since_ms=NOW - 9000, until_ms=NOW - 8001)
    assert [e["time"] for e in found] == [NOW - 8001, NOW - 9000]
