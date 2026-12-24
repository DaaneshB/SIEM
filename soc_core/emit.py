"""Native emit hooks -- the lossless integration path (Path B).

The log-file mappers work with zero changes to either project, but they are
lossy: the IPS text line carries the rule *name* and nothing else, so the
matched pattern, the payload, and the destination IP never reach the SIEM.

These helpers let each project hand soc_core a structured event at detection
time instead. The integration contract is one try/except:

    try:
        from soc_core.emit import emit_ips_detection
        emit_ips_detection(rule=rule, src_ip=ip, dst_port=port,
                           payload=payload, blocked=False, response_time_s=dt)
    except ImportError:
        pass

The sensor must keep running when soc_core is absent. An IPS that fails to
boot because the SIEM is missing is a broken IPS.
"""
from __future__ import annotations

import hashlib
import os
import time
from typing import Any, Optional

from soc_core import taxonomy
from soc_core.ocsf import identity
from soc_core.ocsf.constants import ActionId, DispositionId, Severity
from soc_core.ocsf.detection_finding import build_detection_finding
from soc_core.ocsf.http_activity import build_http_activity
from soc_core.store import EventStore

_STORE: Optional[EventStore] = None


def get_store(path: Optional[str] = None) -> EventStore:
    """Process-wide store handle, opened lazily.

    Lazy because importing soc_core must never create a database file as a
    side effect -- a sensor that touches disk on import is a sensor that
    fails in a read-only container.
    """
    global _STORE
    if _STORE is None:
        _STORE = EventStore(path or os.environ.get("SOC_STORE_PATH", "soc_events.db"))
    return _STORE


def set_store(store: Optional[EventStore]) -> None:
    """Inject a store (tests, or an app that owns its own connection)."""
    global _STORE
    _STORE = store


def _synthetic_uid(*parts: Any) -> str:
    payload = "\x00".join(str(p) for p in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def emit_ips_detection(
    *,
    rule: dict[str, Any],
    src_ip: Optional[str],
    dst_port: Optional[int],
    payload: Optional[str] = None,
    blocked: bool = False,
    response_time_s: Optional[float] = None,
    firewall_rule: Optional[str] = None,
    time_ms: Optional[int] = None,
    store: Optional[EventStore] = None,
    also_matched: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Emit an OCSF Detection Finding directly from the IPS detection path.

    Args:
        rule: the matched rules.json entry, i.e. {name, pattern, ports}.
            Passing the whole rule (not just its name) is the entire point:
            the pattern that fired is what an analyst needs to judge a false
            positive, and it is exactly what the text log drops.
    """
    now_ms = time_ms if time_ms is not None else int(time.time() * 1000)
    rule_name = rule.get("name")
    attack = taxonomy.classify_ips_rule(rule_name)

    event = build_detection_finding(
        time_ms=now_ms,
        finding_uid=identity.detection_uid(
            source="ips", rule_name=rule_name, src_ip=src_ip,
            dst_port=dst_port, time_ms=now_ms, payload=payload),
        title=rule_name or "IPS detection",
        attack=attack,
        src_ip=src_ip,
        dst_port=dst_port,
        rule_name=rule_name,
        rule_pattern=rule.get("pattern"),
        payload=payload,
        blocked=blocked,
        response_time_ms=(response_time_s * 1000) if response_time_s is not None else None,
        firewall_rule=firewall_rule or (f"DROP {src_ip}" if blocked and src_ip else None),
        source="ips",
    )
    # No raw log line exists on this path, so build_base did not derive a uid.
    event["metadata"]["uid"] = event["finding_info"]["uid"]
    if also_matched:
        # Other rules the same packet matched; same field the socket path sets.
        event.setdefault("unmapped", {})["also_matched"] = [str(n) for n in also_matched][:16]

    (store or get_store()).insert(event)
    return event


def emit_http_activity(
    *,
    src_ip: Optional[str],
    method: Optional[str],
    path: Optional[str],
    status_code: Optional[int] = None,
    response_size: int = 0,
    user_agent: str = "",
    referrer: str = "",
    target: Optional[str] = None,
    attack_label: Optional[str] = None,
    time_ms: Optional[int] = None,
    store: Optional[EventStore] = None,
) -> dict[str, Any]:
    """Emit an OCSF HTTP Activity event from labctl's telemetry path.

    Args:
        attack_label: labctl.telemetry.classify() output, or None for benign.
    """
    now_ms = time_ms if time_ms is not None else int(time.time() * 1000)
    attack = taxonomy.classify_labctl_label(attack_label)

    if attack is None:
        severity = Severity.INFORMATIONAL
        action_id, disposition_id, is_alert = ActionId.ALLOWED, DispositionId.ALLOWED, False
    else:
        severity = attack.severity_id
        action_id, disposition_id, is_alert = ActionId.OBSERVED, DispositionId.ALLOWED, True

    event = build_http_activity(
        time_ms=now_ms,
        src_ip=src_ip,
        method=method,
        path=path,
        status_code=status_code,
        response_size=response_size,
        user_agent=user_agent,
        referrer=referrer,
        target=target,
        severity_id=severity,
        attack=attack,
        action_id=action_id,
        disposition_id=disposition_id,
        is_alert=is_alert,
        source="labctl",
    )
    # The shared definition, so this path and the TCP collector agree. They
    # did not: the same request emitted both ways produced two different
    # uids and stored twice.
    event["metadata"]["uid"] = identity.http_activity_uid(
        source="labctl", time_ms=now_ms, src_ip=src_ip, method=method,
        path=path, status_code=status_code, user_agent=user_agent,
        response_size=response_size, referrer=referrer, target=target,
    )

    (store or get_store()).insert(event)
    return event
