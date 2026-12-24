"""The VPS's own health lines into sensor-health records.

One line every 5 minutes, written by deploy/vps/soc-health, becomes one
record per sensor. They go to the operational table, never to the events, so
nothing here changes an attack count.
"""
from __future__ import annotations

import json
import time
from typing import Any, Iterator, Optional

from soc_core.ocsf import base as ocsf_base
from soc_core.ocsf.identity import event_uid

#: Sensor names accepted from the VPS, and the name each is stored under.
SENSORS = {"honeypot": "honeypot", "cowrie": "cowrie", "ipsd": "ips"}

#: The same for deleted logs, which include the health log's own.
COLLECTED = {**SENSORS, "health": "health"}

#: Our health check connects to the sensors from this loopback address, so
#: its records can be told from real traffic. Nothing on the internet can
#: send from it.
CHECK_ADDRESS = "127.0.0.77"

#: Share of the log disk above which the sensor is reported in trouble.
DISK_WARNING = 0.95


def _int(value: Any) -> int:
    return value if type(value) is int and 0 <= value < 1 << 53 else 0


def removed_files(line: str) -> list[tuple[str, int, int]]:
    """(sensor, inode, size) of finished logs the VPS deleted. Inode 0 stands
    for the ones it only counted."""
    found = []
    try:
        for sensor in json.loads(line)["sensors"][:16]:
            name = COLLECTED.get(sensor.get("name"))
            if name is None:
                continue
            found += [(name, _int(f["inode"]), _int(f["size"]))
                      for f in sensor.get("removed", [])[:1000]]
            found.append((name, 0, _int(sensor.get("removed_more_bytes"))))
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return []
    return [f for f in found if f[2]]


def map_line(line: str) -> list[dict[str, Any]]:
    """The health records in one line. Empty if it is not a health line."""
    try:
        report = json.loads(line)
    except (ValueError, TypeError, RecursionError):
        return []
    if not isinstance(report, dict) or not isinstance(report.get("sensors"), list):
        return []
    time_ms = report.get("time_ms")
    if type(time_ms) is not int or not 0 <= time_ms <= ocsf_base.TIME_ABSURD_MAX_MS:
        return []
    # A line from the future (a wrong clock at boot) would stay the newest
    # check for good and hide every later failure.
    time_ms = min(time_ms, int(time.time() * 1000))
    return [r for s in report["sensors"][:16] for r in _sensor(s, time_ms)]


def _sensor(entry: Any, time_ms: int) -> Iterator[dict[str, Any]]:
    if not isinstance(entry, dict) or entry.get("name") not in SENSORS:
        return
    if "active" not in entry:
        return  # switched off on purpose; only its old logs are still kept
    source = SENSORS[entry["name"]]
    disk = entry.get("disk_used")
    disk = disk if isinstance(disk, (int, float)) and not isinstance(disk, bool) else None
    problems = []
    ports = entry.get("ports") if isinstance(entry.get("ports"), list) else []
    for port in ports[:16]:
        if isinstance(port, dict) and port.get("ok") is not True:
            detail = str(port.get("detail"))[:60]
            problems.append(f"port {_int(port.get('port'))}: {detail}")
    # ipsd's own answer (`ipsd status`): anything but 0 is worth reading.
    report = entry.get("report") if isinstance(entry.get("report"), dict) else {}
    code = report.get("code")
    if report and code != 0:
        problems.append(str(report.get("text") or f"no answer (code {_int(code)})")[:200]
                        .replace("\n", " "))
    if entry.get("active") is not True:
        problems = ["service not running"]
    if disk is not None and disk >= DISK_WARNING:
        problems.append(f"log disk {disk:.0%} full")
    if entry.get("at_limit") is True:
        problems.append("at its connection limit")
    lost = _int(entry.get("lost"))
    if lost:
        problems.append(f"{lost} observation(s) lost since it started")

    counts = ", ".join(f"{k} {_int(entry[k])}" for k in ("accepted", "recorded", "refused")
                       if k in entry)
    message = "; ".join(problems) or ("its own report is good" if report else "all ports answered")
    if counts:
        message += f" ({counts})"
    if disk is not None:
        message += f" [disk {disk:.0%}]"
    # Code 1 alone: it works, and has lost something. Degraded, not down.
    level = "INFO" if not problems else "WARNING" if code == 1 and len(problems) == 1 else "ERROR"
    yield record(source, level, "check", message, time_ms)
    if entry.get("restarted") is True:
        yield record(source, "INFO", "check_restart",
                     "restarted by the health check after 3 failures", time_ms)


def record(source: str, level: str, kind: str, message: str, time_ms: int) -> dict[str, Any]:
    """One row for the operational table."""
    return {"uid": event_uid("vps", source, kind, time_ms, message),
            "time_ms": time_ms, "source": source, "level": level, "kind": kind,
            "src_ip": None, "message": message[:500], "raw": ""}

