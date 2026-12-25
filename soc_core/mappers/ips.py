"""Map DaaneshB/IPS `ips_events.log` lines to OCSF Detection Findings.

The IPS writes a human-readable line:

    [2026-07-03 12:00:00.123] [ALERT] Detected ... | SRC_IP: 192.0.2.9 |
        ATTACK: SQL Injection (Union Based) | PORT: 80 | RESPONSE_TIME: 4.10ms

Fields are read from right to left, because the free-text message can itself
contain " | " (the startup banner does).

This mapper is lossy by construction: the text line does not carry the
matched pattern, the payload, or the destination IP. That loss is the
argument for soc_core.emit -- see WEEK1_PLAN.md section 5.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone, tzinfo
from typing import Any, Iterator, Optional

from soc_core import taxonomy
from soc_core.ocsf.base import event_uid
from soc_core.ocsf.detection_finding import build_detection_finding

# --- timestamp normalization -------------------------------------------------
#
# ipsd writes its log's timestamps with no UTC offset, in *local* time. The
# labctl access log, by contrast, carries an explicit offset ("+0000") because
# Apache/nginx emit one.
#
# Left alone, that means the same attack recorded by both sensors lands hours
# apart in the store, and the cross-sensor correlation silently returns nothing
# -- no error, just an empty result, which is the worst kind of failure. Every
# timestamp is therefore resolved to an absolute UTC epoch here, at the edge of
# the pipeline, and nowhere else.
#
# Default is the collector host's local zone, which is correct when the IPS and
# the collector run on the same machine (the normal case). Override with
# SOC_IPS_LOG_TZ when shipping logs off-box:
#
#     SOC_IPS_LOG_TZ=UTC        - the IPS host runs UTC
#     SOC_IPS_LOG_TZ=+05:30     - fixed offset
#     SOC_IPS_LOG_TZ=local      - collector local time (default)

_TZ_OFFSET_RE = re.compile(r"^(?P<sign>[+-])(?P<hh>\d{2}):?(?P<mm>\d{2})$")


def _resolve_tz(spec: Optional[str]) -> Optional[tzinfo]:
    """Return a tzinfo for a SOC_IPS_LOG_TZ spec, or None to mean local time."""
    if not spec or spec.lower() == "local":
        return None
    if spec.upper() in {"UTC", "Z", "GMT"}:
        return timezone.utc

    match = _TZ_OFFSET_RE.match(spec)
    if match:
        from datetime import timedelta

        minutes = int(match.group("hh")) * 60 + int(match.group("mm"))
        if match.group("sign") == "-":
            minutes = -minutes
        return timezone(timedelta(minutes=minutes))

    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(spec)
    except Exception as exc:  # noqa: BLE001 - bad config must be loud, not silent
        raise ValueError(
            f"SOC_IPS_LOG_TZ={spec!r} is not 'local', 'UTC', a +HH:MM offset, "
            f"or an IANA zone name"
        ) from exc


def log_timezone() -> Optional[tzinfo]:
    """The timezone IPS log timestamps are interpreted in (None = host local)."""
    return _resolve_tz(os.environ.get("SOC_IPS_LOG_TZ"))

_LINE_RE = re.compile(
    r"^\[(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\] "
    r"\[(?P<type>[A-Z]+)\] (?P<rest>.*)$"
)

_FIELD_KEYS = ("SRC_IP", "ATTACK", "PORT", "RESPONSE_TIME")

#: Only these event types describe a detection. INFO and ERROR are the IPS's
#: operational log (startup banner, firewall failures) -- real signals for an
#: ops dashboard, but not findings, and folding them in would inflate every
#: alert count on the SIEM.
_DETECTION_TYPES = frozenset({"ALERT", "BLOCK"})

SOURCE = "ips"


def parse_line(line: str) -> Optional[dict[str, Any]]:
    """Parse one IPS log line into its raw fields, or None if not a log line."""
    match = _LINE_RE.match(line.strip())
    if not match:
        return None

    ts_str = match.group("ts")
    naive = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S.%f")
    tz = log_timezone()
    # A naive datetime's .timestamp() already assumes host local time, so
    # attaching a tzinfo is only needed when the log came from elsewhere.
    aware = naive if tz is None else naive.replace(tzinfo=tz)

    parsed: dict[str, Any] = {
        "timestamp": ts_str,
        "epoch": aware.timestamp(),
        "event_type": match.group("type"),
        "src_ip": None,
        "attack": None,
        "port": None,
        "response_time_ms": None,
    }

    segments = match.group("rest").split(" | ")
    while len(segments) > 1:
        key, sep, value = segments[-1].partition(": ")
        if not (sep and key in _FIELD_KEYS):
            break
        segments.pop()
        if key == "SRC_IP":
            parsed["src_ip"] = value
        elif key == "ATTACK":
            parsed["attack"] = value
        elif key == "PORT":
            parsed["port"] = int(value) if value.isdigit() else None
        elif key == "RESPONSE_TIME":
            try:
                parsed["response_time_ms"] = float(value.rstrip("ms"))
            except ValueError:
                parsed["response_time_ms"] = None

    parsed["message"] = " | ".join(segments)
    return parsed


def to_ocsf(parsed: dict[str, Any], raw: str) -> Optional[dict[str, Any]]:
    """Convert parsed IPS fields into an OCSF Detection Finding.

    Returns None for non-detection event types, so the caller can keep
    operational lines out of the findings pipeline without special-casing.
    """
    if parsed["event_type"] not in _DETECTION_TYPES:
        return None

    time_ms = int(parsed["epoch"] * 1000)
    attack = taxonomy.classify_ips_rule(parsed["attack"])
    blocked = parsed["event_type"] == "BLOCK"

    event = build_detection_finding(
        time_ms=time_ms,
        finding_uid=event_uid(SOURCE, raw, time_ms),
        title=parsed["attack"] or parsed["message"] or "IPS detection",
        attack=attack,
        src_ip=parsed["src_ip"],
        dst_port=parsed["port"],
        rule_name=parsed["attack"],
        blocked=blocked,
        response_time_ms=parsed["response_time_ms"],
        firewall_rule=(
            f"DROP {parsed['src_ip']}" if blocked and parsed["src_ip"] else None
        ),
        source=SOURCE,
        raw=raw,
        message=parsed["message"],
    )
    # A BLOCK line says what was done about a hit that has an ALERT line of
    # its own, unless ipsd folded it into the ones before. Counting both would make every blocked attack two alerts.
    event["is_alert"] = not blocked
    return event


def map_line(line: str) -> Optional[dict[str, Any]]:
    """Parse and convert a single raw log line in one step."""
    parsed = parse_line(line)
    if parsed is None:
        return None
    return to_ocsf(parsed, line.rstrip("\n"))


def map_file(path: str) -> Iterator[dict[str, Any]]:
    """Yield an OCSF event for every detection line in an IPS log file."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                event = map_line(line)
                if event is not None:
                    yield event
    except FileNotFoundError:
        return
