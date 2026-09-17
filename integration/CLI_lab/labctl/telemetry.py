"""Parse and classify HTTP access-log traffic hitting lab targets.

labctl spins up intentionally-vulnerable web apps (Juice Shop, DVWA, ...).
This module turns the access logs those containers emit into structured
request events so the dashboard can show what traffic — benign and
malicious — is actually reaching the practice range.

Input format: the NCSA "combined" log format that Apache (DVWA) and nginx
emit and that most web front-ends can be configured to produce:

    IP - - [10/Jul/2026:12:00:00 +0000] "GET /path HTTP/1.1" 200 1234 "ref" "ua"

Choosing the combined format (rather than a labctl-specific format) means
the parser works against real container logs unchanged — labctl reads what
the target already writes, and adds no logging requirement to the target.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Iterator, Optional

from urllib.parse import unquote_plus as _unquote_plus

from labctl import siem

# One regex for the whole combined line. Non-greedy request/UA fields so an
# embedded quote (attack payloads love quotes) can't swallow later fields;
# the surrounding literal `" ` / ` "` anchors keep each field bounded.
_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}|-) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?\s*$'
)

_TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_line(line: str, target: Optional[str] = None) -> Optional[dict]:
    """Parse one combined-format access-log line into a dict, or None.

    Args:
        line: the raw log line.
        target: optional labctl target name this log belongs to, so the
            dashboard can attribute traffic per target.
    """
    m = _COMBINED_RE.match(line.strip())
    if not m:
        return None

    ts_str = m.group("ts")
    try:
        epoch = datetime.strptime(ts_str, _TS_FORMAT).timestamp()
    except ValueError:
        # A malformed timestamp shouldn't discard an otherwise-useful line;
        # fall back to "now" so the event still surfaces, flagged by ts=None.
        epoch = None

    request = m.group("request")
    method, path, protocol = _split_request(request)

    status = m.group("status")
    size = m.group("size")

    return {
        "target": target,
        "src_ip": m.group("ip"),
        "timestamp": ts_str,
        "epoch": epoch,
        "method": method,
        "path": path,
        "protocol": protocol,
        "status": int(status) if status.isdigit() else None,
        "size": int(size) if size.isdigit() else 0,
        "referer": m.group("referer") or "",
        "user_agent": m.group("ua") or "",
        "raw_request": request,
    }


def _split_request(request: str) -> tuple[str, str, str]:
    """Split a request line 'METHOD path HTTP/x.y' defensively.

    Malformed request lines are common in attack traffic (that's often the
    point), so anything that doesn't split cleanly is returned as an unknown
    method with the whole string as the path rather than raising.
    """
    parts = request.split(" ")
    if len(parts) >= 3:
        return parts[0], " ".join(parts[1:-1]), parts[-1]
    if len(parts) == 2:
        return parts[0], parts[1], ""
    return "-", request, ""


def read_events(path: str, target: Optional[str] = None, limit: Optional[int] = None) -> list[dict]:
    """Parse a whole access-log file, skipping malformed lines.

    limit keeps only the last N parsed events, bounding memory on busy logs.
    """
    events: list[dict] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parsed = parse_line(line, target=target)
                if parsed:
                    events.append(parsed)
    except FileNotFoundError:
        return []
    if limit is not None and len(events) > limit:
        events = events[-limit:]
    return events


# Signature table. Generated from the soc-platform Sigma rule set -- see
# labctl/generated_signatures.py and INTEGRATION.md. Hand-editing this table is
# no longer the right move: edit the Sigma rule and recompile, so the IPS gets
# the same change from the same source.
#
# The literal fallback keeps labctl standalone. On a fresh clone with no
# soc-platform checkout the generated module is absent and the classifier still
# works, with the original hand-written signatures.
try:
    from labctl.generated_signatures import (
        ATTACK_CLASSES as _ATTACK_CLASSES,
        SCANNER_UAS as _GENERATED_UAS,
        SIGNATURES as _GENERATED_SIGNATURES,
    )
    _SIGNATURES = [(label, patterns) for label, patterns in _GENERATED_SIGNATURES]
    _SCANNER_UAS = tuple(_GENERATED_UAS)
    ATTACK_CLASSES = dict(_ATTACK_CLASSES)
    SIGNATURES_SOURCE = "generated"
except ImportError:  # pragma: no cover - exercised by test_generated_signatures
    _SIGNATURES = [
        ("SQL Injection", ("' or '1'='1", "union select", " or 1=1", "'--",
                           "waitfor delay", "; drop table")),
        ("Cross-Site Scripting", ("<script", "javascript:", "onerror=", "onload=", "<svg")),
        ("Path Traversal", ("../", "..\\", "/etc/passwd", "/etc/shadow",
                            "\\windows\\system32")),
        ("Command Injection", (";id", "|id", "$(", "&&whoami", ";cat ")),
        ("Local/Remote File Include", ("php://", "file://", "=http://", "=https://")),
    ]
    _SCANNER_UAS = ("sqlmap", "nikto", "nmap", "nuclei", "dirbuster",
                    "gobuster", "wpscan", "masscan", "hydra")
    ATTACK_CLASSES = {}
    SIGNATURES_SOURCE = "builtin"


def _normalize(text: str) -> str:
    """Return the searchable form of a request string.

    Percent-decodes **once**, then keeps both the raw and decoded forms so a
    pattern matches whether or not the client encoded it. This closes the gap
    found in Week 2: sqlmap sends `1%27%20OR%20%271%27=%271`, which never hit
    the SQLi table because matching ran against the raw path.

    Decoding once rather than recursively is deliberate. Recursive decoding
    invents attacks that were never sent -- `%2525` collapses to `%`, and the
    matcher ends up inspecting a string the client never transmitted.
    """
    if not text:
        return ""
    try:
        decoded = _unquote_plus(text)
    except Exception:  # noqa: BLE001 - malformed encoding must not kill matching
        return text
    return text if decoded == text else f"{text}\n{decoded}"


def classify(event: dict) -> Optional[str]:
    """Return an attack-class label for a request event, or None if benign.

    Scanner user-agents are reported even when the path looks benign, because
    an automated scanner hitting the lab is itself the signal worth surfacing.
    """
    haystack = _normalize(
        f"{event.get('path', '')} {event.get('raw_request', '')}"
    ).casefold()
    for label, needles in _SIGNATURES:
        if any(n in haystack for n in needles):
            return label

    ua = event.get("user_agent", "").casefold()
    if any(tool in ua for tool in _SCANNER_UAS):
        return "Automated Scanner"
    return None


def annotate(event: dict) -> dict:
    """Attach an 'attack' classification field to an event in place."""
    event["attack"] = classify(event)
    return event


def follow(path: str, target: Optional[str] = None, poll_interval: float = 0.5,
           from_start: bool = False) -> Iterator[dict]:
    """Yield parsed+annotated events as they're appended (like `tail -f`).

    Polls rather than using inotify so behaviour matches everywhere labctl
    already runs (Linux/macOS/Windows). Starts at end-of-file by default so a
    dashboard that has already backfilled history doesn't replay it; handles
    the file not existing yet and truncation/rotation (size shrinks -> rewind).
    """
    import os
    import time

    position: Optional[int] = None
    while True:
        try:
            size = os.path.getsize(path)
        except OSError:
            time.sleep(poll_interval)
            continue

        if position is None:
            position = 0 if from_start else size
        if size < position:  # rotated or truncated
            position = 0

        if size > position:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(position)
                for line in f:
                    parsed = parse_line(line, target=target)
                    if parsed:
                        event = annotate(parsed)
                        # Emit from follow(), not from annotate(). annotate() is
                        # also called by the dashboard's per-request read path,
                        # so hooking it there would re-emit the entire log on
                        # every page refresh. follow() is the one place a line
                        # is seen exactly once, as it arrives.
                        siem.emit_request(event, target=target)
                        yield event
                position = f.tell()
        time.sleep(poll_interval)


def aggregate(events: list[dict], timeline_bucket_seconds: int = 60) -> dict:
    """Reduce request events to the aggregates the dashboard renders.

    Done server-side so the numbers are computed once, in one auditable place,
    regardless of client.
    """
    from datetime import datetime as _dt

    by_status_class: dict[str, int] = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0}
    by_attack: dict[str, int] = {}
    by_target: dict[str, int] = {}
    source_counts: dict[str, int] = {}
    path_counts: dict[str, int] = {}
    attacker_ips: dict[str, int] = {}
    timeline: dict[str, dict[str, int]] = {}
    total_bytes = 0
    attack_total = 0

    for ev in events:
        status = ev.get("status")
        bucket_name = f"{status // 100}xx" if isinstance(status, int) and 100 <= status < 600 else "other"
        by_status_class[bucket_name] = by_status_class.get(bucket_name, 0) + 1

        total_bytes += ev.get("size", 0) or 0

        if ev.get("target"):
            by_target[ev["target"]] = by_target.get(ev["target"], 0) + 1

        if ev.get("src_ip"):
            source_counts[ev["src_ip"]] = source_counts.get(ev["src_ip"], 0) + 1

        if ev.get("path"):
            key = ev["path"].split("?", 1)[0][:80]
            path_counts[key] = path_counts.get(key, 0) + 1

        attack = ev.get("attack") if "attack" in ev else classify(ev)
        if attack:
            attack_total += 1
            by_attack[attack] = by_attack.get(attack, 0) + 1
            if ev.get("src_ip"):
                attacker_ips[ev["src_ip"]] = attacker_ips.get(ev["src_ip"], 0) + 1

        epoch = ev.get("epoch")
        if epoch:
            bucket_epoch = int(epoch // timeline_bucket_seconds) * timeline_bucket_seconds
            bucket_key = _dt.fromtimestamp(bucket_epoch).strftime("%H:%M")
            b = timeline.setdefault(bucket_key, {"total": 0, "attacks": 0})
            b["total"] += 1
            if attack:
                b["attacks"] += 1

    top_sources = sorted(source_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
    top_paths = sorted(path_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
    top_attackers = sorted(attacker_ips.items(), key=lambda kv: kv[1], reverse=True)[:10]

    return {
        "total_requests": len(events),
        "attack_requests": attack_total,
        "total_bytes": total_bytes,
        "by_status_class": by_status_class,
        "by_attack": by_attack,
        "by_target": by_target,
        "top_sources": [{"ip": ip, "requests": n} for ip, n in top_sources],
        "top_paths": [{"path": p, "requests": n} for p, n in top_paths],
        "top_attackers": [{"ip": ip, "attacks": n} for ip, n in top_attackers],
        "timeline": [{"time": k, **v} for k, v in sorted(timeline.items())],
    }
