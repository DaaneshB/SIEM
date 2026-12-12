"""Store tests. The idempotency test is the important one."""
from __future__ import annotations

import pytest

from soc_core.mappers import ips, labctl
from soc_core.ocsf.constants import Severity
from soc_core.store import EventStore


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
    """The schema runs with IF NOT EXISTS on every open, which is the whole
    migration story for these -- an existing store picks them up next time
    it is opened. Worth pinning, because the alternative design was a
    migration script and this is only safe while every statement in
    schema.sql is idempotent."""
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
