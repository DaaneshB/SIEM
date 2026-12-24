"""Conformance tests for the OCSF layer.

These check the things that are invisible in a JSON dump but break every
downstream consumer: type_uid arithmetic, required attributes, and the
enum values that were verified against the upstream schema.
"""
from __future__ import annotations

import pytest

from soc_core import taxonomy
from soc_core.ocsf import base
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


# ---------------------------------------------------------------------------
# Numeric bounds
#
# validate() used to check `isinstance(time, int)` and nothing else, so
# `time_ms: 10**18` -- year 31,690,708 -- constructed and stored cleanly, and
# every MIN/MAX, bucket ladder, ORDER BY and sliding-window anchor computed
# off `time_ms` inherited it. The other numeric fields had no bounds at all.
# ---------------------------------------------------------------------------

def _http(**kw):
    args = dict(time_ms=T, src_ip="192.0.2.1", method="GET", path="/a",
                status_code=200)
    args.update(kw)
    return build_http_activity(**args)


@pytest.mark.parametrize("time_ms", [
    0,                              # 1970: an unset clock
    1,
    1796000000,                     # seconds sent where milliseconds meant
    946684799999,                    # one ms before the floor
    4102444800000,                  # year 2100
    253402300799999,                # the last expressible instant
])
def test_an_unbelievable_time_is_clamped_flagged_and_kept(time_ms):
    """Record-and-flag, not reject and not silently clamp.

    A sensor with a broken clock is still producing real attack evidence, so
    dropping the event would make a clock bug into a silent outage. But the
    indexed field must stay inside a range the rest of the store can reason
    about, so it is clamped -- and the clamp has to be impossible to miss.
    """
    event = _http(time_ms=time_ms)

    assert base.TIME_MIN_MS <= event["time"] <= (
        int(__import__("time").time() * 1000) + base.TIME_MAX_SKEW_MS)
    assert event["unmapped"]["original_time"] == time_ms, (
        "the sensor's own claim must survive, or the clamp is just a lie")
    flags = [e for e in event["enrichments"] if e["name"] == base.TIME_FLAG]
    assert len(flags) == 1, "a clamped time with nothing on the event saying so"
    assert flags[0]["value"] == str(time_ms)
    assert flags[0]["data"]["clamped_to"] == event["time"]


def test_a_believable_time_is_left_exactly_alone():
    event = _http(time_ms=T)
    assert event["time"] == T
    assert "unmapped" not in event
    assert not [e for e in event.get("enrichments", [])
                if e["name"] == base.TIME_FLAG]


def test_a_time_that_is_not_a_date_at_all_is_rejected():
    """Above the last instant `datetime` can represent there is no clock that
    could have produced the value and nothing downstream can render it. That
    is a wrapped counter or the wrong bytes, not skew, so it is rejected --
    which the collector counts and logs."""
    for time_ms in (base.TIME_ABSURD_MAX_MS + 1,
                    10 ** 18,        # year 31,690,708 -- the reported value
                    2 ** 70,         # wider than SQLite can bind
                    -1):
        with pytest.raises(OcsfValidationError, match="not an expressible date"):
            _http(time_ms=time_ms)


@pytest.mark.parametrize("bad_time", ["1796000000000", None, 1.5, True])
def test_a_time_that_is_not_an_int_is_rejected(bad_time):
    """`True` included deliberately: bool is an int in Python, so the old
    isinstance check accepted it as epoch millisecond 1."""
    with pytest.raises(OcsfValidationError, match="time must be"):
        _http(time_ms=bad_time)


@pytest.mark.parametrize("severity_id", [7, 42, -1, 100, True, 2.0])
def test_a_severity_outside_the_enum_is_rejected(severity_id):
    """severity_id is a closed OCSF enumeration and it drives triage order.
    A value outside it is a producer bug, not a broken clock, so there is
    nothing to record and flag -- and `by_severity` would grow a bucket no
    analyst can act on."""
    with pytest.raises(OcsfValidationError, match="severity"):
        _http(severity_id=severity_id)


def test_every_severity_in_the_enum_is_accepted():
    for severity_id in c.SEVERITY_NAMES:
        assert _http(severity_id=severity_id)["severity_id"] == severity_id


@pytest.mark.parametrize("port", [65536, -1, 10 ** 9, "80"])
def test_a_port_outside_the_range_is_rejected(port):
    with pytest.raises(OcsfValidationError, match="port"):
        build_detection_finding(
            time_ms=T, finding_uid="a", title="x", attack=taxonomy.get("sqli"),
            src_ip="192.0.2.1", dst_port=port,
        )


@pytest.mark.parametrize("code", [99, 600, 0, 20000])
def test_an_http_status_outside_the_range_is_rejected(code):
    with pytest.raises(OcsfValidationError, match="http_response.code"):
        _http(status_code=code)


def test_a_category_that_does_not_match_the_class_is_rejected():
    """category_uid and class_uid are redundant by construction, which means
    they can disagree -- and a consumer routing on category would send the
    event to the wrong pipeline with nothing erroring."""
    event = _http()
    event["category_uid"] = 2
    with pytest.raises(OcsfValidationError, match="category_uid"):
        validate(event)


def test_an_unknown_class_uid_is_rejected():
    event = _http()
    event["class_uid"] = 9999
    event["type_uid"] = type_uid(9999, event["activity_id"])
    with pytest.raises(OcsfValidationError, match="class_uid"):
        validate(event)
