"""The socd ingest protocol: line-delimited JSON over localhost TCP.

One JSON object per line, UTF-8, `\\n`-terminated. No handshake, no framing
header, no response required.

    {"kind":"ips_detection","rule":{...},"src_ip":"...","payload":"...", ...}

Design notes, because each choice here was a real decision:

**TCP, not a Unix socket.** A Unix socket is the better fit on Linux and would
be the obvious pick. But this project is developed on Windows, and Rust's
`UnixListener` is Unix-only. Localhost TCP behaves identically everywhere and
costs microseconds that do not matter at these rates.

**NDJSON, not HTTP.** No dependency on either side, inspectable with `nc`, and
a sensor can write a line and move on without waiting for a reply. The sensors
sit on the packet path; a blocking round-trip to the SIEM is exactly the
coupling this project has refused since Week 1.

**Fire-and-forget.** The client does not read a response. An ack would make
the sensor's throughput depend on the collector's, which is backwards -- the
collector is the thing allowed to be slow.

**The delivery guarantee, stated honestly: at-most-once, with a small bounded
loss on collector restart.** Without an ack, TCP gives the sender no
synchronous signal that a write reached anybody -- `sendall` into a socket the
peer has already closed succeeds locally, and the RST arrives some
round-trips later. The client checks for a closed peer before each send and
reconnects when it finds one, but the detection is not instantaneous:
*measured, a restart costs two messages* before delivery resumes (see
tests/test_ingest_protocol.py). Not one, which is what a first reading of the
code suggests -- the honest number came from running it.

Closing that gap entirely needs an ack, and an ack is the coupling this
protocol exists to avoid. For security telemetry it is the right trade,
because the sensor still writes its text log: a restart costs the real-time
copy of two events, never the forensic record.

**Replaces the Python import hook.** The hook works, but it makes a sensor
depend on a Python package. Awkward when the collector is a Rust binary, and
impossible if a sensor is ever written in another language. A socket has
neither problem, and degradation is unchanged: socket -> log-only.
"""
from __future__ import annotations

import json
import logging
import os
import select
import socket
from typing import Any, Optional

_log = logging.getLogger(__name__)

#: Bumped only on a breaking change to the line format. Sent in `hello` so a
#: mismatched pair is visible in the collector's log instead of producing
#: quietly-dropped events.
PROTOCOL_VERSION = 1

DEFAULT_HOST = os.environ.get("SOC_INGEST_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("SOC_INGEST_PORT", "5140"))

#: Message kinds. `hello` is optional and carries no event.
KIND_HELLO = "hello"
KIND_IPS_DETECTION = "ips_detection"
KIND_HTTP_ACTIVITY = "http_activity"
KIND_OPS = "ops_event"

VALID_KINDS = frozenset({KIND_HELLO, KIND_IPS_DETECTION, KIND_HTTP_ACTIVITY, KIND_OPS})

#: Cap on a single line. A sensor sending an unbounded payload would otherwise
#: let one hostile request exhaust the collector's memory -- the payload is
#: attacker-controlled by definition, so this bound is a security control, not
#: a performance tweak.
MAX_LINE_BYTES = 64 * 1024


class ProtocolError(ValueError):
    """A line was not a valid ingest message."""


def encode(message: dict[str, Any]) -> bytes:
    """Serialize one message to a wire line."""
    if message.get("kind") not in VALID_KINDS:
        raise ProtocolError(f"unknown kind {message.get('kind')!r}")
    line = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(line) > MAX_LINE_BYTES:
        raise ProtocolError(f"message is {len(line)} bytes, limit {MAX_LINE_BYTES}")
    return line


def decode(line: bytes | str) -> dict[str, Any]:
    """Parse one wire line, raising ProtocolError on anything malformed."""
    if isinstance(line, bytes):
        if len(line) > MAX_LINE_BYTES:
            raise ProtocolError(f"line exceeds {MAX_LINE_BYTES} bytes")
        try:
            line = line.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProtocolError(f"line is not valid UTF-8: {exc}") from exc

    stripped = line.strip()
    if not stripped:
        raise ProtocolError("empty line")
    try:
        message = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"not JSON: {exc}") from exc
    if not isinstance(message, dict):
        raise ProtocolError("message is not a JSON object")
    kind = message.get("kind")
    if kind not in VALID_KINDS:
        raise ProtocolError(f"unknown kind {kind!r}")
    return message


def hello(sensor: str) -> dict[str, Any]:
    return {"kind": KIND_HELLO, "protocol": PROTOCOL_VERSION, "sensor": sensor}


class IngestClient:
    """Fire-and-forget NDJSON client.

    Connects lazily and reconnects at most once per send. Every failure mode
    degrades to "did nothing" -- never to an exception reaching the caller,
    because the caller is a packet-inspection worker.
    """

    def __init__(
        self,
        sensor: str,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        timeout: float = 0.25,
    ) -> None:
        self.sensor = sensor
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None

    # -- connection --------------------------------------------------------

    def _connect(self) -> Optional[socket.socket]:
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            # Nagle off: these are small, latency-sensitive, independent lines.
            # Coalescing them buys nothing and delays the first event of a burst.
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(encode(hello(self.sensor)))
            # INFO, because it is rare: the socket is held for the life of
            # the process and reconnects only after the collector restarts.
            # A line per connect is how "the sensor reconnected eleven times
            # last night" becomes answerable at all.
            _log.info("sensor %s connected to collector %s:%d",
                      self.sensor, self.host, self.port)
            return sock
        except OSError as exc:
            # DEBUG, and the level is the whole decision here. This runs on
            # the IPS packet path: with no collector listening, `send()`
            # attempts a connect per message, so a WARNING here would be one
            # line per inspected packet -- the sensor would spend more effort
            # logging the collector's absence than inspecting traffic. The
            # absence is visible anyway, as a sensor that stops reporting,
            # which `soc-ingest health` is built to show.
            _log.debug("sensor %s cannot reach collector %s:%d: %s",
                       self.sensor, self.host, self.port, exc.strerror)
            return None

    def _peer_gone(self) -> bool:
        """Has the collector closed the connection since the last send?

        Checked before sending rather than after, because a write into a
        half-closed socket succeeds locally and the error surfaces later. A
        zero-length read on a readable socket means the peer sent FIN.
        """
        if self._sock is None:
            return True
        try:
            readable, _, errored = select.select([self._sock], [], [self._sock], 0)
        except (OSError, ValueError):
            return True
        if errored:
            return True
        if not readable:
            return False
        try:
            return self._sock.recv(1, socket.MSG_PEEK) == b""
        except BlockingIOError:
            return False
        except OSError:
            return True

    def connected(self) -> bool:
        if self._sock is not None and self._peer_gone():
            self.close()
        if self._sock is None:
            self._sock = self._connect()
        return self._sock is not None

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    # -- sending -----------------------------------------------------------

    def send(self, message: dict[str, Any]) -> bool:
        """Best-effort send. Returns True if the bytes left this process."""
        try:
            payload = encode(message)
        except ProtocolError:
            return False

        for attempt in (1, 2):
            if self._sock is not None and self._peer_gone():
                self.close()
            if self._sock is None:
                self._sock = self._connect()
            if self._sock is None:
                return False
            try:
                self._sock.sendall(payload)
                return True
            except OSError:
                # Collector restarted or the connection went stale. Drop it and
                # retry once; a second failure means nothing is listening.
                self.close()
                if attempt == 2:
                    return False
        return False

    def __enter__(self) -> "IngestClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# message builders -- one per sensor-side call site
# ---------------------------------------------------------------------------

def ips_detection_message(
    *,
    rule: dict[str, Any],
    src_ip: Optional[str],
    dst_port: Optional[int],
    payload: Optional[str] = None,
    blocked: bool = False,
    response_time_s: Optional[float] = None,
    time_ms: Optional[int] = None,
) -> dict[str, Any]:
    """The whole rule goes on the wire, not just its name.

    That is the entire point of this path: the text log records which rule
    fired, not what it fired on, so the pattern and the payload -- the two
    things an analyst needs to judge a false positive -- never reach the SIEM
    through the file. Measured in Week 3: 0 of 101 findings were backtestable.
    """
    message: dict[str, Any] = {
        "kind": KIND_IPS_DETECTION,
        "rule": {
            "name": rule.get("name"),
            "pattern": rule.get("pattern"),
            "ports": list(rule.get("ports", [])),
        },
        "src_ip": src_ip,
        "dst_port": dst_port,
        "blocked": bool(blocked),
    }
    if payload is not None:
        # Truncated on the wire, not just at storage time: an unbounded
        # attacker-controlled payload should never reach the socket at all.
        message["payload"] = payload[:2048]
    if response_time_s is not None:
        message["response_time_s"] = response_time_s
    if time_ms is not None:
        message["time_ms"] = time_ms
    return message


def http_activity_message(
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
) -> dict[str, Any]:
    return {
        "kind": KIND_HTTP_ACTIVITY,
        "src_ip": src_ip,
        "method": method,
        "path": path,
        "status_code": status_code,
        "response_size": response_size,
        "user_agent": user_agent,
        "referrer": referrer,
        "target": target,
        "attack_label": attack_label,
        "time_ms": time_ms,
    }


def ops_message(
    *,
    level: str,
    kind: str,
    message: str,
    src_ip: Optional[str] = None,
    time_ms: Optional[int] = None,
) -> dict[str, Any]:
    return {
        "kind": KIND_OPS,
        "level": level,
        "ops_kind": kind,
        "message": message,
        "src_ip": src_ip,
        "time_ms": time_ms,
    }
