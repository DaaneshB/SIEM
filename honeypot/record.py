"""What a honeypot observation is, on the wire and on disk.

One line of NDJSON per connection, written append-only. The format is
deliberately close to the ingest protocol the sensors already speak, so the
SIEM maps it with the same machinery rather than a special case.

Three rules this format exists to enforce:

**Everything is bounded.** This process sits on the public internet and every
field below is attacker-controlled. A honeypot that can be made to exhaust
its own memory is a honeypot that stops collecting the moment someone
notices. Payloads truncate, credential lists cap, and the per-connection byte
budget is enforced while reading rather than after.

**Nothing is executed, interpreted or resolved.** Payloads are bytes we
record. No shell, no eval, no DNS lookup on a hostname an attacker supplied,
no fetching a URL they reference. The malware URL in a Mirai payload is
evidence, not an instruction.

**Raw bytes survive.** Decoded fields are a convenience; the hex of what
actually arrived is kept, because the interesting attacks are the ones whose
payload does not decode as anything sensible.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

#: Stdlib `logging` only -- see the note in honeypot/service.py for why this
#: package does not import `soc_core.logging`.
_log = logging.getLogger(__name__)

#: Bytes of payload kept per connection. Beyond this the read stops and the
#: record is flagged truncated -- a scanner that opens a socket and streams
#: forever must cost us a fixed amount, not an unbounded one.
MAX_PAYLOAD_BYTES = 4096

#: Credential pairs recorded per connection. Brute-force tools will happily
#: try thousands down one connection.
MAX_CREDENTIALS = 20

#: How long a single connection may hold a worker.
CONNECTION_TIMEOUT_SECONDS = 30.0


#: Keys written first, in this order. See `Observation.to_json`.
_LEADING_KEYS = ("time_ms", "src_ip", "src_port", "dst_port", "service")

#: Size past which the observation log refuses further writes until it is
#: rotated. logrotate's `maxsize` is the first line of defence; this is the
#: one that holds if logrotate is not running.
MAX_LOG_BYTES = int(os.environ.get("HONEYPOT_MAX_LOG_BYTES", str(1 << 30)))


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit]


@dataclass
class Observation:
    """One connection, from accept to close."""

    service: str
    src_ip: str
    src_port: int
    dst_port: int
    time_ms: int
    #: Seconds the peer stayed connected. Scanners disconnect instantly;
    #: something driving a session does not.
    duration_ms: int = 0
    #: Everything that arrived, including what we chose not to store.
    bytes_received: int = 0
    #: What is actually in `payload`. Differs from bytes_received when a
    #: client sent more than the capture budget.
    bytes_captured: int = 0
    truncated: bool = False
    #: Decoded best-effort, for reading. `payload_hex` is the authority.
    payload: str = ""
    payload_hex: str = ""
    #: [[username, password], ...] -- whatever was attempted, never validated
    #: against anything, because nothing here has an account to validate it
    #: against.
    credentials: list[list[str]] = field(default_factory=list)
    #: Protocol-specific extras: HTTP method/path/user-agent, SSH client
    #: banner, Telnet commands. Flat strings only.
    detail: dict[str, str] = field(default_factory=dict)

    def to_json(self) -> str:
        data = asdict(self)
        data["payload"] = _clip(self.payload, MAX_PAYLOAD_BYTES)
        data["payload_hex"] = _clip(self.payload_hex, MAX_PAYLOAD_BYTES * 2)
        data["credentials"] = self.credentials[:MAX_CREDENTIALS]
        data["detail"] = {
            _clip(str(k), 64): _clip(str(v), 512)
            for k, v in list(self.detail.items())[:32]
        }
        # Identity first, then the rest sorted. Fully sorted put `time_ms`
        # after `payload_hex`, so the first 256 bytes of a line -- what the
        # pull transport fingerprints to detect rotation -- held no time and
        # no port, and the same scanner request on two days produced the
        # same head. Leading with the timestamp makes every head unique.
        ordered = {key: data.pop(key) for key in _LEADING_KEYS}
        ordered.update(sorted(data.items()))
        # ensure_ascii=False: a byte that does not decode becomes U+FFFD,
        # which ensure_ascii wrote as the six characters `\ufffd`. 4 KB of
        # 0xff made a 16.6 KB record; as UTF-8 it is three bytes each.
        return json.dumps(ordered, separators=(",", ":"), ensure_ascii=False)


class ObservationLog:
    """Append-only NDJSON sink, safe to share across listener threads.

    Opened per write rather than held open, so log rotation by an external
    tool cannot leave this process writing into an unlinked file -- the usual
    way a long-running collector quietly stops producing output.
    """

    def __init__(self, path: str, max_bytes: int = MAX_LOG_BYTES) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self.written = 0
        #: Writes refused because the file was at `max_bytes`.
        self.capped = 0
        self._last_cap_warning = 0.0
        #: Writes that raised. A honeypot whose disk filled must not look
        #: like one that saw nothing.
        self.failed = 0
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)

    def write(self, observation: Observation) -> bool:
        """Append one observation. Returns False if it could not be written.

        A failure is logged and swallowed rather than raised: the caller is a
        connection worker on a box whose whole job is to keep accepting, and
        one unwritable record must not end the listener. It must also not be
        invisible, which is what raising from a daemon thread amounted to --
        the exception went to `threading.excepthook`, which under systemd
        means stderr nobody reads, while the counters kept climbing.

        The log line names the path and the error type. It does not contain
        the record: `line` here is the full observation, payload and
        harvested credentials included, and a disk-full log is not where that
        belongs.
        """
        line = observation.to_json()
        with self._lock:
            try:
                if os.path.getsize(self.path) >= self.max_bytes:
                    self.capped += 1
                    now = time.monotonic()
                    if now - self._last_cap_warning >= 60:
                        self._last_cap_warning = now
                        _log.error(
                            "%s is at its %d-byte cap; %d observation(s) "
                            "dropped so far. Rotate it.",
                            self.path, self.max_bytes, self.capped)
                    return False
            except OSError:
                pass  # not there yet: the open below creates it
            try:
                # errors="replace": a lone surrogate in a decoded field must
                # cost a character, not the record.
                with open(self.path, "a", encoding="utf-8",
                          errors="replace") as handle:
                    handle.write(line + "\n")
            except OSError as exc:
                self.failed += 1
                # errno and strerror, not str(exc): both come from the OS,
                # neither can contain anything the peer sent.
                _log.error(
                    "could not append a %d-byte observation to %s: "
                    "%s (errno %s)",
                    len(line), self.path, exc.strerror, exc.errno)
                return False
            self.written += 1
        return True


def now_ms() -> int:
    return int(time.time() * 1000)
