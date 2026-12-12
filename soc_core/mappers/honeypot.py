"""Honeypot observations into OCSF.

The deliberate choice here is that a honeypot event is **not a new kind of
event**. It uses the same attack taxonomy, the same OCSF classes and the same
uid derivation as the lab range, so one query spans both and the dashboard
needs no special case. A credential-stuffing attempt against the honeypot and
one against a lab target are the same `brute_force` class; the only thing
that differs is where it came from.

What is genuinely new is the *source*: these events come from the public
internet rather than from traffic someone generated on purpose. That is what
makes them worth geolocating, and it is the one field the lab range can never
produce.

Classification follows the data, not the port:

* HTTP requests go through the same Sigma evaluation the lab's access logs
  use, so a Log4Shell probe arriving at the honeypot classifies exactly as it
  would arriving at juice-shop -- no second rule set to maintain.
* Credential attempts (telnet, RDP) are `brute_force` when repeated and
  `credential_access` for a single pair.
* A connection that sends nothing is `scanner`: somebody mapping the port,
  which is information even though no payload followed.
* SMB1 is called out as `exploit_public_app` -- in 2026 that dialect is
  exploit tooling, not a host.
"""
from __future__ import annotations

import json
from typing import Any, Iterator, Optional

from soc_core import taxonomy
from soc_core.ocsf import identity
from soc_core.ocsf.constants import ActionId, DispositionId, Severity
from soc_core.ocsf.detection_finding import build_detection_finding
from soc_core.ocsf.http_activity import build_http_activity

SOURCE = "honeypot"

#: A honeypot has no legitimate traffic. Every connection is unsolicited, so
#: nothing here is ever "benign" the way a lab request can be -- the floor is
#: reconnaissance, not noise.
_SCANNER = taxonomy.BY_UID["scanner"]
_BRUTE_FORCE = taxonomy.BY_UID["brute_force"]
_CREDENTIAL = taxonomy.BY_UID["credential_access"]
_EXPLOIT = taxonomy.BY_UID["exploit_public_app"]
_DISCOVERY = taxonomy.BY_UID["network_discovery"]


def _classify(record: dict[str, Any]) -> taxonomy.AttackClass:
    service = record.get("service", "")
    detail = record.get("detail") or {}
    credentials = record.get("credentials") or []

    if credentials:
        return _BRUTE_FORCE if len(credentials) > 1 else _CREDENTIAL

    if service == "smb" and detail.get("dialect") == "smb1":
        return _EXPLOIT

    if service in ("smb", "rdp"):
        return _DISCOVERY

    if detail.get("phase") == "connect_only":
        return _SCANNER

    return _SCANNER


def _http_event(record: dict[str, Any], raw: str) -> Optional[dict[str, Any]]:
    """An HTTP observation, classified by the same rules as the lab range."""
    from soc_core.mappers import labctl as labctl_mapper

    detail = record.get("detail") or {}
    path = detail.get("path", "")
    method = detail.get("method", "")
    if not path and not method:
        return None

    # Reuse the lab's classifier verbatim. The point is that a probe is a
    # probe wherever it lands; maintaining a second taxonomy for the same
    # payloads is how two parts of one system start disagreeing.
    synthetic = {
        "method": method,
        "path": path,
        "user_agent": detail.get("user-agent", ""),
        "referer": detail.get("referer", ""),
        "raw_request": detail.get("request_line", ""),
        "status": 404,
    }
    label = labctl_mapper.classify(synthetic)
    attack = taxonomy.classify_labctl_label(label) if label else None
    if attack is None:
        attack = _SCANNER

    event = build_http_activity(
        time_ms=record["time_ms"],
        src_ip=record.get("src_ip"),
        method=method or "GET",
        path=path or "/",
        status_code=404,
        response_size=0,
        user_agent=detail.get("user-agent", ""),
        referrer=detail.get("referer", ""),
        target=SOURCE,
        severity_id=attack.severity_id,
        attack=attack,
        # Observed, never allowed: the honeypot answers, but nothing is
        # actually served and nothing is actually blocked.
        action_id=ActionId.OBSERVED,
        disposition_id=DispositionId.ALLOWED,
        is_alert=True,
        source=SOURCE,
    )
    event["metadata"]["uid"] = identity.http_activity_uid(
        source=SOURCE, time_ms=record["time_ms"], src_ip=record.get("src_ip"),
        method=method, path=path, status_code=404,
        user_agent=detail.get("user-agent", ""),
        response_size=0, referrer=detail.get("referer", ""), target=SOURCE,
    )
    return event


def _detection_event(record: dict[str, Any], raw: str) -> dict[str, Any]:
    """Everything that is not HTTP becomes a Detection Finding."""
    attack = _classify(record)
    service = record.get("service", "unknown")
    detail = record.get("detail") or {}
    credentials = record.get("credentials") or []

    if credentials:
        shown = ", ".join(f"{u}/{p}" if p else u for u, p in credentials[:5])
        title = f"{service.upper()} credential attempt"
        payload = f"{len(credentials)} pair(s): {shown}"
    elif detail.get("phase") == "connect_only":
        title = f"{service.upper()} connection, no payload"
        payload = ""
    else:
        title = f"{service.upper()} probe"
        payload = record.get("payload", "")[:512]

    finding_uid = identity.detection_uid(
        source=SOURCE, rule_name=title, src_ip=record.get("src_ip"),
        dst_port=record.get("dst_port"), time_ms=record["time_ms"],
        payload=payload)
    event = build_detection_finding(
        time_ms=record["time_ms"],
        finding_uid=finding_uid,
        title=title,
        attack=attack,
        src_ip=record.get("src_ip"),
        dst_port=record.get("dst_port"),
        rule_name=title,
        rule_pattern=detail.get("phase"),
        payload=payload,
        # A honeypot never blocks. It has nothing to protect, and a block
        # would end the conversation that is the entire point.
        blocked=False,
        source=SOURCE,
    )
    # The store keys on metadata.uid, and only `finding_info.uid` was being
    # set -- so these events fell through to the store's fallback, which
    # derives an id from `id(event)`, a memory address. Re-ingesting the
    # same log inserted the whole file again, which is exactly what the
    # pull collector does after a crash between fetch and write.
    event.setdefault("metadata", {})["uid"] = finding_uid
    return event


def map_record(record: dict[str, Any], raw: str = "") -> Optional[dict[str, Any]]:
    """One honeypot observation into one OCSF event."""
    if not isinstance(record, dict):
        return None
    if "time_ms" not in record or "service" not in record:
        return None

    service = record.get("service")
    if service in ("http", "https"):
        event = _http_event(record, raw)
        if event is not None:
            return _annotate(event, record)

    return _annotate(_detection_event(record, raw), record)


def _annotate(event: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    """Attach the honeypot-specific facts the taxonomy has no slot for."""
    enrichments = event.setdefault("enrichments", [])
    enrichments.append({
        "name": "honeypot_service",
        "value": record.get("service", ""),
        "provider": SOURCE,
    })
    if record.get("truncated"):
        enrichments.append({
            "name": "payload_truncated",
            "value": str(record.get("bytes_received", 0)),
            "provider": SOURCE,
        })
    credentials = record.get("credentials") or []
    if credentials:
        enrichments.append({
            "name": "credentials_attempted",
            "value": str(len(credentials)),
            "provider": SOURCE,
        })
        # Usernames are the fingerprint; passwords are kept in the payload
        # where they belong rather than in a queryable column, so a casual
        # query cannot accidentally surface a credential list.
        event.setdefault("finding_info", {})["src_url"] = None
    return event


def map_line(line: str) -> Optional[dict[str, Any]]:
    line = line.strip()
    if not line:
        return None
    try:
        record = json.loads(line)
    except (ValueError, TypeError):
        return None
    return map_record(record, raw=line)


def map_file(path: str) -> Iterator[dict[str, Any]]:
    """Every observation in an NDJSON log, skipping what will not parse."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                event = map_line(line)
                if event is not None:
                    yield event
    except FileNotFoundError:
        return
