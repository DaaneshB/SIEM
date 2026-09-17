"""Native emit path -- the lossless integration both repos will adopt."""
from __future__ import annotations

from soc_core import emit
from soc_core.ocsf.base import validate
from soc_core.ocsf.constants import ActionId, DispositionId

RULE = {
    "name": "SQL Injection (Union Based)",
    "pattern": "UNION",
    "ports": [80, 8080, 443, 3306, 5432],
}


def test_emit_carries_the_pattern_the_text_log_drops(store):
    """The whole argument for Path B: the IPS log line records only the rule
    *name*, so an analyst triaging a false positive can't see what actually
    matched. Here it survives."""
    event = emit.emit_ips_detection(
        rule=RULE, src_ip="198.51.100.23", dst_port=80,
        payload="GET /x?q=1 UNION SELECT 1,2,3", blocked=True,
        response_time_s=0.0124, store=store,
    )
    validate(event)
    sources = event["finding_info"]["data_sources"]
    assert "signature:UNION" in sources
    assert event["evidences"][0]["data"]["payload"].startswith("GET /x?q=1 UNION")
    assert event["action_id"] == ActionId.DENIED
    assert event["disposition_id"] == DispositionId.BLOCKED
    assert store.count() == 1


def test_emitted_events_are_queryable_like_mapped_ones(store):
    emit.emit_ips_detection(rule=RULE, src_ip="198.51.100.23", dst_port=80, store=store)
    emit.emit_http_activity(
        src_ip="198.51.100.23", method="GET", path="/x?q=1 union select 1",
        status_code=500, attack_label="SQL Injection", target="juice-shop", store=store,
    )
    stats = store.stats()
    assert stats["by_attack_class"] == {"sqli": 2}
    assert stats["by_source"] == {"ips": 1, "labctl": 1}


def test_benign_emit_is_not_an_alert(store):
    event = emit.emit_http_activity(
        src_ip="192.0.2.14", method="GET", path="/index.html",
        status_code=200, attack_label=None, store=store,
    )
    assert event["is_alert"] is False


def test_emit_is_idempotent_for_identical_input(store):
    kwargs = dict(rule=RULE, src_ip="198.51.100.23", dst_port=80,
                  payload="UNION SELECT", time_ms=1783080000000, store=store)
    emit.emit_ips_detection(**kwargs)
    emit.emit_ips_detection(**kwargs)
    assert store.count() == 1


def test_importing_soc_core_does_not_touch_disk(tmp_path, monkeypatch):
    """A sensor that creates a database file on import fails in a read-only
    container. The store must be opened lazily, never at import time."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(emit, "_STORE", None)
    import importlib

    importlib.reload(emit)
    assert not list(tmp_path.iterdir())
