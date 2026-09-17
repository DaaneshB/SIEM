"""Store tests. The idempotency test is the important one."""
from __future__ import annotations

from soc_core.mappers import ips, labctl
from soc_core.ocsf.constants import Severity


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
