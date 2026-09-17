"""Conformance tests for the OCSF layer.

These check the things that are invisible in a JSON dump but break every
downstream consumer: type_uid arithmetic, required attributes, and the
enum values that were verified against the upstream schema.
"""
from __future__ import annotations

import pytest

from soc_core import taxonomy
from soc_core.ocsf import constants as c
from soc_core.ocsf.base import OcsfValidationError, build_base, event_uid, type_uid, validate
from soc_core.ocsf.detection_finding import build_detection_finding
from soc_core.ocsf.http_activity import build_http_activity

T = 1783080000000  # 2026-07-03T12:00:00Z


def test_type_uid_arithmetic():
    assert type_uid(4002, 3) == 400203
    assert type_uid(2004, 1) == 200401


def test_http_get_is_activity_3_not_1():
    """The mapping is alphabetical over the IANA method registry. Getting this
    wrong is the classic hand-rolled-OCSF bug and it is silent."""
    assert c.HttpActivity.GET == 3
    assert c.HttpActivity.POST == 6
    assert c.HTTP_METHOD_ACTIVITY["GET"] == 3


def test_class_and_category_alignment():
    assert c.CATEGORY_OF_CLASS[c.ClassUid.HTTP_ACTIVITY] == c.Category.NETWORK_ACTIVITY
    assert c.CATEGORY_OF_CLASS[c.ClassUid.DETECTION_FINDING] == c.Category.FINDINGS


def test_event_uid_is_deterministic_and_source_scoped():
    a = event_uid("ips", "line", T)
    assert a == event_uid("ips", "line", T)
    assert a != event_uid("labctl", "line", T)   # same text, different sensor
    assert a != event_uid("ips", "line", T + 1)


def test_validate_rejects_wrong_type_uid():
    event = build_base(class_uid=4002, activity_id=3, time_ms=T, source="labctl")
    event["type_uid"] = 999999
    event["http_request"] = {"http_method": "GET"}
    with pytest.raises(OcsfValidationError, match="type_uid"):
        validate(event)


def test_validate_enforces_http_activity_constraint():
    """OCSF: at_least_one(http_request, http_response)."""
    event = build_base(class_uid=4002, activity_id=3, time_ms=T, source="labctl")
    with pytest.raises(OcsfValidationError, match="at_least_one"):
        validate(event)


def test_validate_requires_finding_info():
    event = build_base(class_uid=2004, activity_id=1, time_ms=T, source="ips")
    with pytest.raises(OcsfValidationError, match="finding_info"):
        validate(event)


def test_unknown_http_method_keeps_the_label():
    """activity_id 99 (Other) must carry the source-specific label, otherwise
    the method is lost entirely."""
    event = build_http_activity(
        time_ms=T, src_ip="192.0.2.1", method="PROPFIND", path="/", status_code=207,
    )
    assert event["activity_id"] == c.HttpActivity.OTHER
    assert event["activity_name"] == "PROPFIND"


def test_detected_versus_blocked_use_security_control_not_two_classes():
    """One event stream, an outcome field -- so 'what fraction of detections
    were actually enforced?' stays answerable."""
    detected = build_detection_finding(
        time_ms=T, finding_uid="a", title="x", attack=taxonomy.get("sqli"), blocked=False,
    )
    blocked = build_detection_finding(
        time_ms=T, finding_uid="b", title="x", attack=taxonomy.get("sqli"), blocked=True,
    )
    assert detected["class_uid"] == blocked["class_uid"] == 2004
    assert detected["action_id"] == c.ActionId.OBSERVED
    assert detected["disposition_id"] == c.DispositionId.UNKNOWN
    assert blocked["action_id"] == c.ActionId.DENIED
    assert blocked["disposition_id"] == c.DispositionId.BLOCKED
    assert detected["is_alert"] and blocked["is_alert"]


def test_severity_comes_from_the_attack_class():
    """Severity is a property of the class, not of the individual signature,
    so triage priority is consistent across sensors."""
    critical = build_detection_finding(
        time_ms=T, finding_uid="a", title="x", attack=taxonomy.get("cmd_injection"),
    )
    low = build_detection_finding(
        time_ms=T, finding_uid="b", title="x", attack=taxonomy.get("scanner"),
    )
    assert critical["severity_id"] == c.Severity.CRITICAL
    assert low["severity_id"] == c.Severity.LOW


def test_payload_evidence_is_truncated():
    event = build_detection_finding(
        time_ms=T, finding_uid="a", title="x", attack=taxonomy.get("sqli"),
        src_ip="192.0.2.1", payload="A" * 5000,
    )
    assert len(event["evidences"][0]["data"]["payload"]) == 512


def test_benign_http_activity_is_valid_and_not_an_alert():
    event = build_http_activity(
        time_ms=T, src_ip="192.0.2.1", method="GET", path="/index.html", status_code=200,
    )
    validate(event)
    assert event["is_alert"] is False
    assert "attacks" not in event


def test_observables_are_populated_for_pivoting():
    event = build_http_activity(
        time_ms=T, src_ip="192.0.2.1", method="GET", path="/a", status_code=200,
    )
    values = {o["value"] for o in event["observables"]}
    assert "192.0.2.1" in values and "/a" in values


def test_raw_data_is_preserved():
    raw = '192.0.2.1 - - [...] "GET /a HTTP/1.1" 200 1'
    event = build_http_activity(
        time_ms=T, src_ip="192.0.2.1", method="GET", path="/a", status_code=200, raw=raw,
    )
    assert event["raw_data"] == raw
