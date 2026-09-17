"""OCSF HTTP Activity (4002) construction -- the labctl web telemetry class."""
from __future__ import annotations

from typing import Any, Optional

from soc_core.ocsf.base import add_observables, build_base, ip_observable, url_observable, validate
from soc_core.ocsf.constants import (
    ACTION_NAMES,
    DISPOSITION_NAMES,
    HTTP_METHOD_ACTIVITY,
    ActionId,
    ClassUid,
    DispositionId,
    HttpActivity,
    Severity,
)


def build_http_activity(
    *,
    time_ms: int,
    src_ip: Optional[str],
    method: Optional[str],
    path: Optional[str],
    protocol: Optional[str] = None,
    status_code: Optional[int] = None,
    response_size: int = 0,
    user_agent: str = "",
    referrer: str = "",
    target: Optional[str] = None,
    severity_id: int = Severity.INFORMATIONAL,
    attack: Optional[Any] = None,
    action_id: int = ActionId.ALLOWED,
    disposition_id: int = DispositionId.ALLOWED,
    is_alert: bool = False,
    source: str = "labctl",
    raw: Optional[str] = None,
    message: Optional[str] = None,
) -> dict[str, Any]:
    """Build an OCSF HTTP Activity event.

    Args:
        attack: an optional taxonomy.AttackClass. When present the
            security_control profile fields (attacks, action, disposition,
            is_alert) are populated -- an unclassified request is still a
            valid HTTP Activity event, just without a control outcome.

    The security_control profile is applied here rather than emitting a
    separate Detection Finding for every hostile request, per OCSF's own
    guidance on modelling atomic alerts: a control that observed or acted on
    an activity should annotate that activity, not duplicate it.
    """
    method_upper = (method or "").upper()
    activity_id = HTTP_METHOD_ACTIVITY.get(method_upper, HttpActivity.OTHER)
    activity_name = None
    if activity_id == HttpActivity.OTHER:
        # OCSF mandates activity_name carry the source-specific label when
        # activity_id is 99 -- otherwise the method is silently lost.
        activity_name = method_upper or "Unknown"

    event = build_base(
        class_uid=ClassUid.HTTP_ACTIVITY,
        activity_id=int(activity_id),
        activity_name=activity_name,
        time_ms=time_ms,
        severity_id=severity_id,
        source=source,
        raw=raw,
        message=message,
    )

    http_request: dict[str, Any] = {
        "http_method": method_upper or "UNKNOWN",
        "url": {"path": path or "", "text": path or ""},
    }
    if protocol:
        http_request["version"] = protocol
    if user_agent:
        http_request["user_agent"] = user_agent
    if referrer:
        http_request["referrer"] = referrer
    event["http_request"] = http_request

    if status_code is not None:
        event["http_response"] = {"code": status_code, "length": response_size or 0}
        event["status_id"] = 1 if status_code < 400 else 2   # base_event: Success / Failure
        event["status"] = "Success" if status_code < 400 else "Failure"

    if src_ip:
        event["src_endpoint"] = {"ip": src_ip}
    if target:
        # The labctl target name is the closest thing to a destination host.
        event["dst_endpoint"] = {"hostname": target}

    if attack is not None:
        event["attacks"] = [attack.as_ocsf_attack()]
        event["action_id"] = int(action_id)
        event["action"] = ACTION_NAMES.get(action_id, "Other")
        event["disposition_id"] = int(disposition_id)
        event["disposition"] = DISPOSITION_NAMES.get(disposition_id, "Unknown")
        event["is_alert"] = bool(is_alert)
        event.setdefault("enrichments", []).append(
            {
                "name": "attack_class",
                "provider": "soc_core.taxonomy",
                "value": attack.uid,
                "data": {"label": attack.label, "technique": attack.technique_uid},
            }
        )
    else:
        event["is_alert"] = False

    add_observables(
        event,
        [
            o
            for o in (
                ip_observable(src_ip, "src_endpoint.ip"),
                url_observable(path),
            )
            if o
        ],
    )

    return validate(event)
