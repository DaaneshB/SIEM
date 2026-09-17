"""OCSF Detection Finding (2004) construction -- the IPS detection class."""
from __future__ import annotations

from typing import Any, Optional

from soc_core.ocsf.base import add_observables, build_base, ip_observable, validate
from soc_core.ocsf.constants import (
    ACTION_NAMES,
    DISPOSITION_NAMES,
    ActionId,
    ClassUid,
    DispositionId,
    FindingActivity,
    FindingStatus,
    Severity,
)


def build_detection_finding(
    *,
    time_ms: int,
    finding_uid: str,
    title: str,
    attack: Any,
    src_ip: Optional[str] = None,
    dst_port: Optional[int] = None,
    rule_name: Optional[str] = None,
    rule_pattern: Optional[str] = None,
    payload: Optional[str] = None,
    blocked: bool = False,
    response_time_ms: Optional[float] = None,
    firewall_rule: Optional[str] = None,
    severity_id: Optional[int] = None,
    source: str = "ips",
    raw: Optional[str] = None,
    message: Optional[str] = None,
) -> dict[str, Any]:
    """Build an OCSF Detection Finding for an IPS signature hit.

    The alert-versus-block distinction is carried by the security_control
    profile, not by two different event classes:

        detected only  -> action_id 3 (Observed),  disposition_id 0 (Unknown)
        firewall block -> action_id 2 (Denied),    disposition_id 2 (Blocked)

    That mirrors how a commercial IPS reports: one event stream, an outcome
    field. Splitting alert and block into separate classes would make
    'how many of my detections were actually enforced?' an unanswerable
    question, which is exactly the metric that matters for an IPS.
    """
    severity = severity_id if severity_id is not None else attack.severity_id

    event = build_base(
        class_uid=ClassUid.DETECTION_FINDING,
        activity_id=int(FindingActivity.CREATE),
        time_ms=time_ms,
        severity_id=severity,
        source=source,
        raw=raw,
        message=message or title,
    )

    finding_info: dict[str, Any] = {
        "uid": finding_uid,
        "title": title,
        "types": [attack.label],
        "desc": attack.description,
        "created_time": time_ms,
        "analytic": {
            "name": rule_name or title,
            "type": "Rule",
            "type_id": 1,           # analytic.type_id 1 = Rule
            "uid": rule_name or title,
        },
        "attacks": [attack.as_ocsf_attack()],
    }
    if rule_pattern:
        # The literal signature string that matched. Kept because 'which rule
        # fired' without 'what did it match on' is not enough to triage a
        # false positive.
        finding_info["analytic"]["algorithm"] = "aho-corasick literal"
        finding_info["src_url"] = None
        finding_info.setdefault("data_sources", []).append(f"signature:{rule_pattern}")

    event["finding_info"] = finding_info
    event["status_id"] = int(FindingStatus.NEW)
    event["status"] = "New"
    event["confidence_id"] = 3 if blocked else 2      # High when enforced, Medium when observed
    event["confidence"] = "High" if blocked else "Medium"

    # --- security_control profile ------------------------------------------
    action_id = ActionId.DENIED if blocked else ActionId.OBSERVED
    disposition_id = DispositionId.BLOCKED if blocked else DispositionId.UNKNOWN
    event["action_id"] = int(action_id)
    event["action"] = ACTION_NAMES[action_id]
    event["disposition_id"] = int(disposition_id)
    event["disposition"] = DISPOSITION_NAMES[disposition_id]
    event["is_alert"] = True
    event["attacks"] = [attack.as_ocsf_attack()]
    if firewall_rule:
        event["firewall_rule"] = {"uid": firewall_rule, "name": firewall_rule}

    # --- evidence ----------------------------------------------------------
    evidence: dict[str, Any] = {}
    if src_ip:
        evidence["src_endpoint"] = {"ip": src_ip}
    if dst_port:
        evidence["dst_endpoint"] = {"port": dst_port}
    if payload:
        # Truncated: an analyst needs enough payload to judge, not the whole
        # packet, and unbounded payloads make the store unqueryable.
        evidence["data"] = {"payload": payload[:512]}
    if evidence:
        event["evidences"] = [evidence]

    if src_ip:
        event["src_endpoint"] = {"ip": src_ip}
    if dst_port:
        event["dst_endpoint"] = {"port": dst_port}

    if response_time_ms is not None:
        event.setdefault("enrichments", []).append(
            {
                "name": "response_time_ms",
                "provider": "ips.post_detection",
                "value": str(response_time_ms),
            }
        )
    event.setdefault("enrichments", []).append(
        {
            "name": "attack_class",
            "provider": "soc_core.taxonomy",
            "value": attack.uid,
            "data": {"label": attack.label, "technique": attack.technique_uid},
        }
    )

    add_observables(event, [o for o in (ip_observable(src_ip, "src_endpoint.ip"),) if o])
    return validate(event)
