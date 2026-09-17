"""Base OCSF event construction and validation.

Everything both event classes share lives here so the two builders can't
drift apart on metadata, timestamps or uid derivation.
"""
from __future__ import annotations

import hashlib
from typing import Any, Optional

import soc_core
from soc_core.ocsf.constants import (
    ACTIVITY_NAMES,
    CATEGORY_NAMES,
    CATEGORY_OF_CLASS,
    CLASS_NAMES,
    SEVERITY_NAMES,
    Severity,
)

PRODUCT_NAME = "soc-platform"
VENDOR_NAME = "DaaneshB"

#: Attributes OCSF marks required on every event, plus the two we always
#: populate for provenance. Checked by validate() so a malformed event is
#: caught at construction time rather than three layers downstream.
REQUIRED_BASE_FIELDS = (
    "activity_id",
    "category_uid",
    "class_uid",
    "metadata",
    "severity_id",
    "time",
    "type_uid",
)


def type_uid(class_uid: int, activity_id: int) -> int:
    """OCSF type_uid = class_uid * 100 + activity_id."""
    return class_uid * 100 + activity_id


def event_uid(source: str, raw: str, time_ms: int) -> str:
    """Deterministic event identifier.

    Derived from the source, the raw log line and the event time rather than
    randomly generated, so re-ingesting the same log file is idempotent. A
    SIEM whose event count grows every time the collector restarts reports
    numbers that are simply false, and that is the most common defect in
    home-built pipelines.
    """
    digest = hashlib.sha256(f"{source}\x00{time_ms}\x00{raw}".encode("utf-8"))
    return digest.hexdigest()[:32]


def build_base(
    *,
    class_uid: int,
    activity_id: int,
    time_ms: int,
    severity_id: int = Severity.INFORMATIONAL,
    source: str,
    raw: Optional[str] = None,
    message: Optional[str] = None,
    activity_name: Optional[str] = None,
) -> dict[str, Any]:
    """Return the OCSF attributes common to every event this platform emits.

    Args:
        class_uid: OCSF class (see constants.ClassUid).
        activity_id: class-specific activity enum value.
        time_ms: event time as epoch milliseconds (OCSF `time` is ms).
        severity_id: constants.Severity value.
        source: originating sensor, 'ips' or 'labctl'. Recorded in
            metadata.logged_by *and* mirrored into an unmapped-free custom
            field so the store can index it without parsing metadata.
        raw: the original log line. Retained verbatim in `raw_data` so an
            analyst can always get back to ground truth, and so the event
            uid is reproducible.
        message: human-readable summary.
        activity_name: overrides the looked-up caption; required when
            activity_id is 99 (Other).
    """
    category_uid = CATEGORY_OF_CLASS[class_uid]
    name = activity_name or ACTIVITY_NAMES.get(class_uid, {}).get(activity_id, "Other")

    event: dict[str, Any] = {
        "activity_id": activity_id,
        "activity_name": name,
        "category_uid": int(category_uid),
        "category_name": CATEGORY_NAMES[category_uid],
        "class_uid": int(class_uid),
        "class_name": CLASS_NAMES[class_uid],
        "type_uid": type_uid(class_uid, activity_id),
        "severity_id": int(severity_id),
        "severity": SEVERITY_NAMES.get(severity_id, "Other"),
        "time": time_ms,
        "metadata": {
            "version": soc_core.OCSF_VERSION,
            "logged_time": time_ms,
            "log_provider": source,
            "product": {
                "name": PRODUCT_NAME,
                "vendor_name": VENDOR_NAME,
                "version": soc_core.__version__,
                "feature": {"name": source},
            },
            "profiles": ["security_control"],
        },
    }

    if message:
        event["message"] = message
    if raw is not None:
        event["raw_data"] = raw
        event["metadata"]["uid"] = event_uid(source, raw, time_ms)
    return event


def add_observables(event: dict[str, Any], observables: list[dict[str, Any]]) -> dict[str, Any]:
    """Attach OCSF observables (pivotable entities: IPs, URLs, hostnames).

    Observables are what make an event pivotable in a SIEM UI -- 'show me
    everything about this IP' works because every class agrees on where the
    IP lives, regardless of which class-specific field it came from.
    """
    existing = event.setdefault("observables", [])
    existing.extend(o for o in observables if o.get("value"))
    return event


# OCSF observable type_ids (dictionary.json: observable.type_id).
OBSERVABLE_HOSTNAME = 1
OBSERVABLE_IP = 2
OBSERVABLE_URL = 6
OBSERVABLE_USER_AGENT = 16


def ip_observable(value: Optional[str], name: str) -> Optional[dict[str, Any]]:
    if not value:
        return None
    return {"name": name, "type": "IP Address", "type_id": OBSERVABLE_IP, "value": value}


def url_observable(value: Optional[str], name: str = "http_request.url.path") -> Optional[dict[str, Any]]:
    if not value:
        return None
    return {"name": name, "type": "URL String", "type_id": OBSERVABLE_URL, "value": value}


class OcsfValidationError(ValueError):
    """Raised when a constructed event is missing OCSF-required attributes."""


def validate(event: dict[str, Any]) -> dict[str, Any]:
    """Assert the OCSF-required attributes are present and self-consistent.

    Deliberately strict about type_uid: a wrong type_uid is invisible in a
    JSON dump but breaks every consumer that routes on it.
    """
    missing = [f for f in REQUIRED_BASE_FIELDS if f not in event]
    if missing:
        raise OcsfValidationError(f"event missing required base fields: {missing}")

    expected = type_uid(event["class_uid"], event["activity_id"])
    if event["type_uid"] != expected:
        raise OcsfValidationError(
            f"type_uid {event['type_uid']} != class_uid*100+activity_id ({expected})"
        )

    if event["class_uid"] == 2004 and "finding_info" not in event:
        raise OcsfValidationError("detection_finding requires finding_info")

    if event["class_uid"] == 4002 and not (
        "http_request" in event or "http_response" in event
    ):
        raise OcsfValidationError(
            "http_activity constraint at_least_one(http_request, http_response) violated"
        )

    if not isinstance(event.get("time"), int):
        raise OcsfValidationError("time must be epoch milliseconds (int)")

    return event
