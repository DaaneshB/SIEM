"""Map IPS operational log lines (INFO / ERROR) to sensor-health records.

Week 1 dropped these on the floor -- correctly, because folding a startup
banner into the findings pipeline inflates every alert count. But dropping
them entirely means the unified dashboard cannot tell you a sensor stopped
reporting, and a SIEM that can't detect a dead sensor is worse than no SIEM:
it shows a reassuring zero.

So they are parsed here into a separate shape, stored in a separate table,
and rendered in a separate panel. They are never OCSF events and never
counted as findings.
"""
from __future__ import annotations

from typing import Any, Iterator, Optional

from soc_core.mappers.ips import _LINE_RE, parse_line
from soc_core.ocsf.base import event_uid

SOURCE = "ips"

#: Operational levels. Anything else is a detection and belongs to
#: mappers.ips -- the two mappers partition the log, they don't overlap.
# WARNING belongs here. It was in neither mapper: this one took
# {"INFO","ERROR"} and the detection mapper takes {"ALERT","BLOCK"}, so a
# WARNING line fell through both -- while this module's own docstring claims
# "the two mappers partition the log, they don't overlap."
#
# That mattered because the one WARNING at the time was sniffer.py's "Packet
# queue full - dropping packet" (ipsd now has others too). A sensor shedding
# packets under load therefore reported status: healthy, which is the precise
# failure this module's header says it exists to prevent -- "a SIEM that
# can't detect a dead sensor is worse than no SIEM: it shows a reassuring
# zero".
_OPS_LEVELS = frozenset({"INFO", "WARNING", "ERROR"})


def _classify_kind(level: str, message: str) -> str:
    """Bucket an operational line into a kind the health panel can count.

    Substring matching against the messages post_detection.log_event() and
    sniffer.py actually emit. Deliberately coarse: the goal is 'is the sensor
    healthy', not a full ops taxonomy, and an over-specific classifier here
    would need updating every time a log string is reworded.
    """
    lowered = message.casefold()

    # ipsd's once-a-minute report. First, because it names the mode and the
    # packets not inspected, and would pass for a startup or a loss below.
    if lowered.startswith("health: "):
        return "health"

    if level == "WARNING":
        if "block queue full" in lowered:  # the packets were inspected
            return "block_failure"
        if "queue full" in lowered or "not inspected" in lowered:
            return "packet_drop"
        return "warning"

    if level == "ERROR":
        if "failed to block" in lowered or "error blocking" in lowered:
            return "block_failure"
        if "timeout blocking" in lowered:
            return "block_timeout"
        if "log file" in lowered:
            return "log_write_failure"
        if "pattern matching" in lowered:
            return "matcher_error"
        return "error"

    if "started" in lowered or "mode:" in lowered:
        return "startup"
    if "shutdown" in lowered or "stopping" in lowered or "summary" in lowered:
        return "shutdown"
    if "already blocked" in lowered:
        return "duplicate_block_skipped"
    return "info"


def map_line(line: str) -> Optional[dict[str, Any]]:
    """Parse one operational line, or None if it is a detection or not a log line."""
    if not _LINE_RE.match(line.strip()):
        return None

    parsed = parse_line(line)
    if parsed is None or parsed["event_type"] not in _OPS_LEVELS:
        return None

    raw = line.rstrip("\n")
    time_ms = int(parsed["epoch"] * 1000)
    message = parsed["message"]

    return {
        "uid": event_uid(f"{SOURCE}:ops", raw, time_ms),
        "time_ms": time_ms,
        "source": SOURCE,
        "level": parsed["event_type"],
        "kind": _classify_kind(parsed["event_type"], message),
        "src_ip": parsed["src_ip"],
        "message": message,
        "raw": raw,
    }


def map_file(path: str) -> Iterator[dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                record = map_line(line)
                if record is not None:
                    yield record
    except FileNotFoundError:
        return
