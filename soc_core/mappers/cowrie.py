"""Cowrie's JSON log into OCSF.

Cowrie plays SSH and Telnet on the VPS. Its events are stored with source
`honeypot`, the same as our own listener's, so the dashboard page and the
credential-stuffing rule count both without knowing which program answered.

What is copied out of a record is an approved list of fields per event type.
Nothing else is, and `message` least of all: Cowrie writes
`login attempt [root/hunter2] succeeded` there, so copying it would undo every
other precaution in this file.

    session.connect            one connection
    client.kex                 the same connection, now with its HASSH
    login.failed / .success    one password tried
    command.input              one command line, classified by the shell rules
    session.file_download(.failed) / file_upload   a file fetched or sent
    direct-tcpip.request       an attempt to use the box as a proxy
    telnet.exploit_attempt / client.malformed_packet   an attack on the server

`map_line` needs no state, so a batch that ends in the middle of a session
costs nothing. The collector passes an `OpenInput` along: Cowrie logs every
line typed on its own, and a password fed to `chpasswd <<EOF` is on the next
one.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Optional

from soc_core import credhash, taxonomy
from soc_core.mappers.honeypot import SOURCE, _ip, _port, _scalar
from soc_core.mappers.shell_redact import (MARK, OpenText, continued_input,
                                          open_input_of, redact_command, redact_url)
from soc_core.ocsf import base as ocsf_base
from soc_core.ocsf.detection_finding import build_detection_finding
from soc_core.ocsf.identity import event_uid

PROVIDER = "cowrie"

#: Characters of a command the rules read. Bounds the time a regex can take
#: on a line an attacker wrote.
MAX_CLASSIFIED_CHARS = 4096

#: Events with nothing to store. Listed so that a new event type in a later
#: Cowrie release shows up as "not understood" instead of disappearing.
IGNORED_EVENTS = frozenset({
    "cowrie.client.version",      # HASSH, on client.kex, says more
    "cowrie.client.size",
    "cowrie.client.var",
    "cowrie.client.kex_unexpected",
    "cowrie.client.fingerprint",
    "cowrie.command.chpasswd",    # holds the new password
    "cowrie.command.failed",      # the same line already came as command.input
    "cowrie.command.success",
    "cowrie.direct-tcpip.data",
    "cowrie.direct-tcpip.redirect",
    "cowrie.direct-tcpip.tunnel",
    "cowrie.log.closed",
    "cowrie.log.open",
    "cowrie.session.closed",
    "cowrie.session.params",
    "cowrie.session.input",
    "cowrie.telnet.error",
    "cowrie.telnet.exploit_success",   # follows exploit_attempt
    "cowrie.telnet.option",
    "cowrie.tunnelproxy-tcpip.data",
})

_command_rules: Optional[list[Any]] = None


def command_rules() -> list[Any]:
    """The shell command rules. Raises if there are none: an install without
    its rules must not quietly label every attack as an ordinary command."""
    global _command_rules
    if _command_rules is None:
        from soc_core.detect import load_rules

        rules = [r for r in load_rules() if r.custom.get("kind") == "command"]
        if not rules:
            raise RuntimeError("no shell command rules (kind: command) in the rule set")
        _command_rules = rules
    return _command_rules


def reset_rule_cache() -> None:
    global _command_rules
    _command_rules = None


#: Most serious first, for a line that matches several rules. The others are
#: listed on the event.
_PRIORITY = ("ssh_key_persistence", "cryptomining", "tool_transfer", "account_change")


def classify_command(command: str) -> tuple[taxonomy.AttackClass, list[str]]:
    """The attack class of a command line and the titles of the rules it hit."""
    from soc_core.detect.evaluate import matches

    synthetic = {"evidences": [{"process": {"cmd_line": command[:MAX_CLASSIFIED_CHARS]}}]}
    hits = [r for r in command_rules() if matches(r, synthetic)]
    if not hits:
        return taxonomy.BY_UID["shell_command"], []
    hits.sort(key=lambda r: _PRIORITY.index(r.attack_class)
              if r.attack_class in _PRIORITY else len(_PRIORITY))
    return taxonomy.BY_UID[hits[0].attack_class], [r.title for r in hits]


def _time_ms(record: dict[str, Any]) -> Optional[int]:
    text = record.get("timestamp")
    if not isinstance(text, str):
        return None
    try:
        when = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    ms = int(when.timestamp() * 1000)
    return ms if 0 <= ms <= ocsf_base.TIME_ABSURD_MAX_MS else None


class OpenInput:
    """Sessions in the middle of a here-document or a quoted string, and what
    ends it. In memory only: a session cut in two by the end of a run falls
    back to what one line alone gives away."""

    MAX_SESSIONS = 1000

    def __init__(self) -> None:
        self._open: dict[str, OpenText] = {}

    def redact(self, session: str, command: str) -> str:
        """`command`, without what belongs to an earlier line's input."""
        opened = self._open.pop(session, None)
        shown: Optional[str] = command
        if opened is None:
            following = open_input_of(command)
        else:
            shown, following = continued_input(command, opened)
        if following and len(self._open) < self.MAX_SESSIONS:
            self._open[session] = following
        if shown is None:
            return MARK
        text = redact_command(shown)
        hidden = opened is not None and opened.hide
        return f"{MARK} {text}".rstrip() if hidden else text


def map_record(record: Any,
               open_input: Optional[OpenInput] = None) -> Optional[dict[str, Any]]:
    """One Cowrie record as one OCSF event, or None if there is none to make."""
    if not isinstance(record, dict):
        return None
    kind = record.get("eventid")
    time_ms = _time_ms(record)
    session = _scalar(record.get("session"), 64)
    if not isinstance(kind, str) or time_ms is None or not session:
        return None

    protocol = "SSH" if record.get("protocol") != "telnet" else "TELNET"
    extra: dict[str, str] = {"honeypot_service": protocol.lower(), "session": session}
    evidence: dict[str, Any] = {}
    rule_name: Optional[str] = None
    payload = ""
    #: What makes this event itself. The time carries Cowrie's microseconds,
    #: so two commands in one millisecond stay two events. Nothing keyed goes
    #: in: with another key the same log would become new events.
    identity: tuple[Any, ...] = (kind, record.get("timestamp"))

    if kind in ("cowrie.session.connect", "cowrie.client.kex"):
        # One event per connection. The fingerprint arrives a moment later
        # and replaces the bare version (see `is_session_event`).
        attack = taxonomy.BY_UID["scanner"]
        title = f"{protocol} connection"
        identity = ("session",)
        hassh = _scalar(record.get("hassh"), 64)
        if hassh:
            extra["hassh"] = hassh
    elif kind in ("cowrie.login.failed", "cowrie.login.success"):
        accepted = kind.endswith("success")
        attack = taxonomy.BY_UID["credential_access"]
        title = f"{protocol} credential attempt"
        user = credhash.username(record.get("username"))
        payload = f"user {user}"
        extra["username"] = user
        extra["login_accepted"] = "true" if accepted else "false"
        password = record.get("password")
        if password not in (None, "") and not isinstance(password, (dict, list)):
            extra["password_code"] = credhash.code(password)
    elif kind == "cowrie.command.input":
        command = record.get("input")
        if not isinstance(command, str) or not command.strip():
            return None
        attack, titles = classify_command(command)
        title = titles[0] if titles else f"{protocol} command"
        rule_name = titles[0] if titles else None
        if len(titles) > 1:
            extra["also_matched"] = ", ".join(titles[1:])
        payload = (open_input or OpenInput()).redact(session, command)
        evidence["process"] = {"cmd_line": payload}
    elif kind in ("cowrie.session.file_download", "cowrie.session.file_download.failed",
                  "cowrie.session.file_upload"):
        attack = taxonomy.BY_UID["tool_transfer"]
        upload = kind.endswith("upload")
        title = f"{protocol} file {'upload' if upload else 'download'}"
        if kind.endswith("failed"):
            title += " attempt"
        url = redact_url(record.get("url"))
        if url:
            evidence["url"] = {"url_string": url}
            payload = url
        digest = _scalar(record.get("shasum"), 64)
        if digest:
            evidence["file"] = {"hashes": [{"algorithm": "SHA-256", "value": digest}]}
        identity += (digest,)
    elif kind == "cowrie.direct-tcpip.request":
        attack = taxonomy.BY_UID["network_discovery"]
        title = f"{protocol} proxy attempt"
        target = _scalar(record.get("dst_ip"), 128) or "?"
        payload = f"to {target}:{_port(record.get('dst_port'))}"
        identity += (payload,)
    elif kind in ("cowrie.telnet.exploit_attempt", "cowrie.client.malformed_packet"):
        attack = taxonomy.BY_UID["exploit_public_app"]
        cve = _scalar(record.get("cve"), 32)
        title = f"{protocol} exploit attempt" if cve else f"{protocol} malformed packet"
        if cve:
            extra["cve"] = cve
            payload = cve
    else:
        return None

    src_ip = _ip(record.get("src_ip"))
    # On a proxy request dst_* is where the attacker wanted to go, not the
    # port they came in on.
    dst_port = None if kind.startswith("cowrie.direct") else _port(record.get("dst_port"))
    uid = event_uid("cowrie", session, src_ip, *identity)
    event = build_detection_finding(
        time_ms=time_ms,
        finding_uid=uid,
        title=title,
        attack=attack,
        src_ip=src_ip,
        dst_port=dst_port,
        rule_name=rule_name or title,
        payload=payload,
        blocked=False,
        source=SOURCE,
    )
    if evidence:
        event.setdefault("evidences", [{}])[0].update(evidence)
    enrichments = event.setdefault("enrichments", [])
    for name, value in extra.items():
        enrichments.append({"name": name, "value": value, "provider": PROVIDER})
    event.setdefault("metadata", {})["uid"] = uid
    return event


def is_session_event(event: dict[str, Any]) -> bool:
    """True for the per-connection event, which a later record may complete."""
    return str((event.get("finding_info") or {}).get("title", "")).endswith(" connection")


def _parse(line: str) -> Any:
    """The record in a line, or None. A lone surrogate, which JSON can spell
    but UTF-8 cannot store, becomes `?` rather than failing the whole batch."""
    try:
        if "\\ud" in line.lower():
            record = json.loads(line)
            clean = json.dumps(record, ensure_ascii=False).encode("utf-8", "replace")
            return json.loads(clean.decode("utf-8"))
        return json.loads(line)
    except (ValueError, TypeError, RecursionError):
        return None


def map_line(line: str, open_input: Optional[OpenInput] = None) -> Optional[dict[str, Any]]:
    return map_record(_parse(line), open_input)


def is_ignored(line: str) -> bool:
    """True if `line` is a record this mapper skips on purpose."""
    record = _parse(line)
    if not isinstance(record, dict):
        return False
    kind = record.get("eventid")
    if kind == "cowrie.command.input":
        return not str(record.get("input") or "").strip()
    return isinstance(kind, str) and kind in IGNORED_EVENTS
