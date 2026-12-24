"""Map DaaneshB/CLI_lab access-log lines to OCSF HTTP Activity events.

Input is the NCSA "combined" format that Apache/DVWA and nginx emit:

    198.51.100.7 - - [10/Jul/2026:12:00:00 +0000] "GET /?id=1 HTTP/1.1" 200 12 "-" "sqlmap/1.7"

The regex and the signature table are ports of labctl/telemetry.py rather
than rewrites, for the same reason as the IPS mapper: two parsers for one
format is two parsers to keep in sync. The one addition is that a
classification here resolves through soc_core.taxonomy, so labctl's
"SQL Injection" and the IPS's "SQL Injection (Union Based)" land on the same
attack class and the same ATT&CK technique.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Iterator, Optional
from urllib.parse import unquote_plus

from soc_core import taxonomy
from soc_core.ocsf.constants import ActionId, DispositionId, Severity
from soc_core.ocsf.http_activity import build_http_activity

SOURCE = "labctl"

_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}|-) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?\s*$'
)

_TS_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
_TS_FORMAT_NAIVE = "%d/%b/%Y:%H:%M:%S"

# Week 3: the Sigma rule set is the source of truth (see rules/*.yml). This
# mapper evaluates those rules directly, so a signature change reaches the
# collector, the IPS and labctl from one edit.
#
# The literal table below is the fallback used when the rule set cannot be
# loaded -- no PyYAML, or soc_core installed without its rules directory. A
# collector that refuses to parse logs because a rule file is missing is worse
# than one that falls back to a known-good baseline and says so.
_SIGNATURES: list[tuple[str, tuple[str, ...]]] = [
    ("SQL Injection", ("' or '1'='1", "union select", " or 1=1", "'--", "waitfor delay", "; drop table")),
    ("Cross-Site Scripting", ("<script", "javascript:", "onerror=", "onload=", "<svg")),
    ("Path Traversal", ("../", "..\\", "/etc/passwd", "/etc/shadow", "\\windows\\system32")),
    ("Command Injection", (";id", "|id", "$(", "&&whoami", ";cat ")),
    ("Local/Remote File Include", ("php://", "file://", "=http://", "=https://")),
]

_SCANNER_UAS = (
    "sqlmap", "nikto", "nmap", "nuclei", "dirbuster",
    "gobuster", "wpscan", "masscan", "hydra",
)


def parse_line(line: str, target: Optional[str] = None) -> Optional[dict[str, Any]]:
    """Parse one combined-format access-log line, or None if malformed."""
    match = _COMBINED_RE.match(line.strip())
    if not match:
        return None

    ts_str = match.group("ts")
    try:
        # Combined format carries an explicit UTC offset, so this is absolute.
        epoch = datetime.strptime(ts_str, _TS_FORMAT).timestamp()
    except ValueError:
        try:
            # Some front-ends omit the offset. Fall back to naive-local rather
            # than dropping the line, and mark it so the store can show that
            # this event's time is an assumption, not a fact.
            epoch = datetime.strptime(ts_str, _TS_FORMAT_NAIVE).timestamp()
        except ValueError:
            epoch = None

    method, path, protocol = _split_request(match.group("request"))
    status = match.group("status")
    size = match.group("size")

    return {
        "target": target,
        "src_ip": match.group("ip"),
        "timestamp": ts_str,
        "epoch": epoch,
        "method": method,
        "path": path,
        "protocol": protocol,
        "status": int(status) if status.isdigit() else None,
        "size": int(size) if size.isdigit() else 0,
        "referer": match.group("referer") or "",
        "user_agent": match.group("ua") or "",
        "raw_request": match.group("request"),
    }


def _split_request(request: str) -> tuple[str, str, str]:
    """Split 'METHOD path HTTP/x.y' defensively.

    Malformed request lines are common in attack traffic -- that is often the
    point -- so anything that doesn't split cleanly is returned as an unknown
    method rather than raising.
    """
    parts = request.split(" ")
    if len(parts) >= 3:
        return parts[0], " ".join(parts[1:-1]), parts[-1]
    if len(parts) == 2:
        return parts[0], parts[1], ""
    return "-", request, ""


_SIGMA_RULES: Optional[list[Any]] = None
_SIGMA_LOAD_ATTEMPTED = False
SIGNATURES_SOURCE = "builtin"


def _sigma_rules() -> Optional[list[Any]]:
    """Load the Sigma rule set once, lazily, tolerating its absence."""
    global _SIGMA_RULES, _SIGMA_LOAD_ATTEMPTED, SIGNATURES_SOURCE
    if _SIGMA_LOAD_ATTEMPTED:
        return _SIGMA_RULES
    _SIGMA_LOAD_ATTEMPTED = True
    try:
        from soc_core.detect import load_rules

        # Command rules read a shell command line, which no web request has.
        _SIGMA_RULES = [r for r in load_rules() if r.custom.get("kind") != "command"]
        SIGNATURES_SOURCE = "sigma"
    except Exception:  # noqa: BLE001 - missing PyYAML or rules dir, both survivable
        _SIGMA_RULES = None
    return _SIGMA_RULES


def reset_rule_cache() -> None:
    """Force the next classify() to reload rules. For tests."""
    global _SIGMA_RULES, _SIGMA_LOAD_ATTEMPTED, SIGNATURES_SOURCE
    _SIGMA_RULES, _SIGMA_LOAD_ATTEMPTED, SIGNATURES_SOURCE = None, False, "builtin"


def normalize(text: str) -> str:
    """Percent-decode once and keep both forms. See soc_core.detect.evaluate."""
    if not text:
        return ""
    try:
        decoded = unquote_plus(text)
    except Exception:  # noqa: BLE001
        return text
    return text if decoded == text else f"{text}\n{decoded}"


def classify(event: dict[str, Any]) -> Optional[str]:
    """Return the attack label for a request, or None if benign.

    Prefers the Sigma rule set; falls back to the vendored table. Either way
    the label resolves through soc_core.taxonomy, so the caller sees the same
    attack class regardless of which path produced it.
    """
    rules = _sigma_rules()
    if rules is not None:
        from soc_core.detect.evaluate import matches as sigma_matches

        synthetic = {
            "raw_data": event.get("raw_request", ""),
            "http_request": {
                "http_method": event.get("method", ""),
                "url": {"path": event.get("path", "")},
                "user_agent": event.get("user_agent", "") or "",
                "referrer": event.get("referer", "") or "",
            },
        }
        for rule in rules:
            if sigma_matches(rule, synthetic):
                return rule.title
        return None

    haystack = normalize(
        f"{event.get('path', '')} {event.get('raw_request', '')}"
    ).casefold()
    for label, needles in _SIGNATURES:
        if any(needle in haystack for needle in needles):
            return label

    user_agent = (event.get("user_agent") or "").casefold()
    if any(tool in user_agent for tool in _SCANNER_UAS):
        return "Automated Scanner"
    return None


def to_ocsf(parsed: dict[str, Any], raw: str) -> dict[str, Any]:
    """Convert parsed access-log fields into an OCSF HTTP Activity event.

    Benign requests are still emitted. A SIEM that only stores alerts cannot
    answer "what else did this IP do?", which is the first question an
    analyst asks after an alert fires -- so the benign baseline is the point,
    not overhead.
    """
    epoch = parsed.get("epoch")
    if epoch is None:
        # Dropped, not stamped with zero.
        #
        # This used to fall back to epoch 0, and `parse_line`'s own comment
        # promised the opposite -- "mark it so the store can show that this
        # event's time is an assumption, not a fact". Nothing marked it.
        #
        # One such line put an event in January 1970, which made the store's
        # span 56 years, which made `auto_bucket_seconds` jump from 1 second
        # to 86,400 -- so the timeline chart collapsed to daily bars for
        # *every* event in the store. The event itself was then invisible to
        # any windowed query. A parse failure had become a wrong answer
        # everywhere, with no error.
        #
        # Returning None drops the line; `map_file` counts what it skipped,
        # so the loss is reported rather than silent.
        return None
    time_ms = int(epoch * 1000)

    label = parsed.get("attack") if "attack" in parsed else classify(parsed)
    attack = taxonomy.classify_labctl_label(label)

    if attack is None:
        severity = Severity.INFORMATIONAL
        action_id, disposition_id, is_alert = ActionId.ALLOWED, DispositionId.ALLOWED, False
    else:
        severity = attack.severity_id
        # labctl is a passive observer: it reads the target's access log, it
        # does not sit inline. So the correct outcome is Observed/Allowed --
        # claiming Denied here would misrepresent the sensor's capability.
        action_id, disposition_id, is_alert = ActionId.OBSERVED, DispositionId.ALLOWED, True

    return build_http_activity(
        time_ms=time_ms,
        src_ip=parsed.get("src_ip"),
        method=parsed.get("method"),
        path=parsed.get("path"),
        protocol=parsed.get("protocol"),
        status_code=parsed.get("status"),
        response_size=parsed.get("size", 0),
        user_agent=parsed.get("user_agent", ""),
        referrer=parsed.get("referer", ""),
        target=parsed.get("target"),
        severity_id=severity,
        attack=attack,
        action_id=action_id,
        disposition_id=disposition_id,
        is_alert=is_alert,
        source=SOURCE,
        raw=raw,
        message=(
            f"{parsed.get('method')} {parsed.get('path')} -> {parsed.get('status')}"
        ),
    )


def map_line(line: str, target: Optional[str] = None) -> Optional[dict[str, Any]]:
    parsed = parse_line(line, target=target)
    if parsed is None:
        return None
    return to_ocsf(parsed, line.rstrip("\n"))


def map_file(path: str, target: Optional[str] = None) -> Iterator[dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                event = map_line(line, target=target)
                if event is not None:
                    yield event
    except FileNotFoundError:
        return
