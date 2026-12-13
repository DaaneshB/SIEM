"""Base OCSF event construction and validation.

Everything both event classes share lives here so the two builders can't
drift apart on metadata, timestamps or uid derivation.
"""
from __future__ import annotations

import hashlib
import logging
import time as _time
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

_log = logging.getLogger(__name__)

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
    # Checked here, not only in validate(), because the event dict is built
    # with `int(severity_id)` / `int(activity_id)`: a float or a bool would
    # be coerced to a plausible enum value before validate() ever sees it,
    # and `severity_id=True` would arrive as Informational.
    for name, value in (("severity_id", severity_id), ("activity_id", activity_id)):
        if not _is_int(value):
            raise OcsfValidationError(
                f"{name} must be an int, got {type(value).__name__}")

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


#: Earliest event time this platform will accept, epoch ms:
#: 2000-01-01T00:00:00Z. Anything below it is a unit mistake (seconds read as
#: milliseconds lands in 1970) or an uninitialised clock, not a real event.
TIME_MIN_MS = 946_684_800_000

#: How far ahead of the collector's own clock a sensor is allowed to be
#: before its timestamp stops being believable.
#:
#: Five minutes, not a day. The first version was 86_400_000 ms, which is
#: exactly `EventStore.DEFAULT_THRESHOLD_LOOKBACK_SECONDS` expressed in
#: milliseconds -- the two were written in the same change and nobody put
#: them side by side. The threshold window is anchored on the newest event
#: time, so one record clamped to `now + 24h` moved that window to
#: [now, now+24h], which by construction contains no real event: 25 brute
#: force events then one record claiming the year 2100, and the rule
#: reported nothing. Silently.
#:
#: A sensor more than five minutes ahead of the collector has a clock
#: problem worth surfacing on its own, and the clamp flags it rather than
#: hiding it. The store also refuses to let a future event pull the
#: threshold anchor forward, because a constant chosen to be comfortably
#: smaller than another constant is not a guarantee -- see
#: `threshold_candidates`. Both are needed; neither alone is the fix.
TIME_MAX_SKEW_MS = 300_000

#: Upper bound on a value that is a *date at all*: 9999-12-31T23:59:59.999Z,
#: the last instant `datetime` can represent. Above it there is no clock to
#: believe -- a wrapped counter, a fuzz value or random bytes parsed as a
#: number, not a machine whose time is wrong -- and nothing downstream can
#: render it. Rejected, see validate().
TIME_ABSURD_MAX_MS = 253_402_300_799_999

#: Enrichment name used to mark an event whose time was not believable.
#: Grep-able, and it reaches the store because enrichments are part of the
#: stored document.
TIME_FLAG = "time_out_of_range"

#: Inclusive bounds for the numeric fields that have one. These are closed
#: domains, not clocks: a value outside them means the producer is wrong
#: about the shape of its own data, so validate() rejects rather than
#: repairs. The event is constructed inside a mapper whose contract is
#: already "one bad record costs one record", so a rejection is bounded --
#: whereas a repaired port or status code would be a number nobody measured.
_ACTIVITY_ID_RANGE = (0, 99)
_PORT_RANGE = (0, 65_535)
_HTTP_CODE_RANGE = (100, 599)


def _is_int(value: Any) -> bool:
    """True for a real integer. `bool` is an `int` in Python and is not one
    here: `severity_id: True` must not pass as severity 1."""
    return isinstance(value, int) and not isinstance(value, bool)


def _check_int_range(event: dict[str, Any], field: str, value: Any,
                     bounds: tuple[int, int]) -> None:
    low, high = bounds
    if not _is_int(value):
        raise OcsfValidationError(f"{field} must be an int, got {type(value).__name__}")
    if not low <= value <= high:
        raise OcsfValidationError(f"{field} {value} outside [{low}, {high}]")


def clamp_event_time(event: dict[str, Any], now_ms: Optional[int] = None) -> dict[str, Any]:
    """Bound `time` to a believable range, recording what was replaced.

    Two different failures arrive in this one field and they get two
    different answers.

    **A machine whose clock is wrong** -- seconds sent where milliseconds
    were meant (lands in 1970), a VM resumed with an unset clock, an epoch
    or timezone mix-up. The timestamp is the only wrong field; the attack
    evidence in the rest of the event is real. Rejecting it turns one
    sensor's clock bug into a silent outage for as long as the clock stays
    broken, and the drop is invisible unless someone reads a skip counter.
    Clamping it *silently* is no better: it writes a number nobody measured
    into the field every chart and every sliding window reads, with nothing
    on the event admitting it -- the exact class of defect this codebase
    keeps finding. So the indexed field is clamped, because `time_ms` is
    what MIN/MAX, bucketing, `ORDER BY` and the threshold evaluator's
    window anchor are computed from; the sensor's original claim is kept
    verbatim in `unmapped.original_time`; an enrichment named
    ``time_out_of_range`` flags the event inside the stored document; and a
    warning is logged at the moment it happens.

    **A value that is not a time** -- above TIME_ABSURD_MAX_MS there is no
    calendar date, so there is no clock that could have produced it and
    nothing downstream can render it. That is a wrapped counter or a parse
    of the wrong bytes, and it is rejected (see validate()), which the
    collector already counts and logs.

    `metadata.logged_time` is deliberately left alone: it is the sensor's
    own statement about when it logged the line, and rewriting it would
    destroy the evidence that the clock is wrong.
    """
    original = event.get("time")
    now = now_ms if now_ms is not None else int(_time.time() * 1000)
    upper = now + TIME_MAX_SKEW_MS

    if not _is_int(original):
        raise OcsfValidationError(
            f"time must be epoch milliseconds (int), got {type(original).__name__}")
    if original < 0 or original > TIME_ABSURD_MAX_MS:
        raise OcsfValidationError(
            f"time {original} is not an expressible date "
            f"(accepted 0..{TIME_ABSURD_MAX_MS} epoch ms)")
    if TIME_MIN_MS <= original <= upper:
        return event

    clamped = TIME_MIN_MS if original < TIME_MIN_MS else upper
    event["time"] = clamped
    event.setdefault("unmapped", {})["original_time"] = original
    event.setdefault("enrichments", []).append({
        "name": TIME_FLAG,
        "provider": "soc_core.ocsf.base",
        "value": str(original),
        "data": {
            "clamped_to": clamped,
            "accepted_range_ms": [TIME_MIN_MS, upper],
        },
    })
    _log.warning(
        "event time %s outside [%s, %s]; clamped to %s and flagged as %s "
        "(source=%s)",
        original, TIME_MIN_MS, upper, clamped, TIME_FLAG,
        (event.get("metadata") or {}).get("log_provider", "unknown"),
    )
    return event


def validate(event: dict[str, Any]) -> dict[str, Any]:
    """Assert the OCSF-required attributes are present and self-consistent.

    Deliberately strict about type_uid: a wrong type_uid is invisible in a
    JSON dump but breaks every consumer that routes on it.

    Numeric fields are range-checked, not just type-checked. `time` is
    clamped and flagged (see clamp_event_time for why it is the one field
    treated that way); every other bounded field is rejected, because those
    are closed enumerations and a value outside them is a producer bug
    rather than a broken clock.
    """
    missing = [f for f in REQUIRED_BASE_FIELDS if f not in event]
    if missing:
        raise OcsfValidationError(f"event missing required base fields: {missing}")

    for field in ("class_uid", "category_uid", "type_uid", "severity_id"):
        if not _is_int(event[field]):
            raise OcsfValidationError(
                f"{field} must be an int, got {type(event[field]).__name__}")
    if event["class_uid"] not in CLASS_NAMES:
        raise OcsfValidationError(f"unknown class_uid {event['class_uid']!r}")
    expected_category = CATEGORY_OF_CLASS[event["class_uid"]]
    if event["category_uid"] != expected_category:
        raise OcsfValidationError(
            f"category_uid {event['category_uid']} != {int(expected_category)} "
            f"for class_uid {event['class_uid']}"
        )
    _check_int_range(event, "activity_id", event["activity_id"], _ACTIVITY_ID_RANGE)
    if event["severity_id"] not in SEVERITY_NAMES:
        raise OcsfValidationError(
            f"severity_id {event['severity_id']!r} is not an OCSF severity "
            f"({sorted(SEVERITY_NAMES)})"
        )

    for endpoint in ("src_endpoint", "dst_endpoint"):
        port = (event.get(endpoint) or {}).get("port")
        if port is not None:
            _check_int_range(event, f"{endpoint}.port", port, _PORT_RANGE)
    code = (event.get("http_response") or {}).get("code")
    if code is not None:
        _check_int_range(event, "http_response.code", code, _HTTP_CODE_RANGE)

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

    clamp_event_time(event)

    return event
