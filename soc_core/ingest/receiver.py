"""Python reference implementation of the socd ingest receiver.

`socd` is the production collector. This exists for three reasons, and the
third is the important one:

  1. It proves the protocol before any Rust is written, so the Rust is built
     against a contract that already has tests.
  2. It lets both sensors adopt the socket path today.
  3. It is the reference the Rust implementation is checked against. When two
     implementations of one protocol disagree, having a tested reference is
     the difference between a debugging session and a guess.

Threaded rather than async: the expected client count is two, the work per
line is a parse plus an insert, and `asyncio` would add a concurrency model to
reason about for no measurable gain. Bounded by `max_clients` so a runaway
sensor cannot spawn threads without limit.
"""
from __future__ import annotations

import logging
import socket
import sqlite3
import threading
import time
from typing import Any, Callable, Optional

from soc_core import taxonomy
from soc_core.logging import bind, new_correlation_id, safe_kv
from soc_core.ocsf import identity
from soc_core.ingest import protocol
from soc_core.ocsf.constants import ActionId, DispositionId, Severity
from soc_core.ocsf.detection_finding import build_detection_finding
from soc_core.ocsf.http_activity import build_http_activity
from soc_core.store import EventStore

_log = logging.getLogger(__name__)


#: Fixed vocabulary for why a line was rejected. Keyed on the prefixes
#: `protocol.decode` raises with, which are literals in this repository --
#: the value substituted into those messages never is, so only the prefix
#: match reaches the log.
_REJECT_REASONS = (
    ("line exceeds", "over the line-length cap"),
    ("line is not valid UTF-8", "not UTF-8"),
    ("empty line", "empty"),
    ("not JSON", "not JSON"),
    ("message is not a JSON object", "JSON but not an object"),
    ("unknown kind", "unknown message kind"),
)


def _reject_reason(exc: Exception) -> str:
    """A loggable reason for a rejection, with no content from the line.

    Returns one of a closed set of strings. `str(exc)` is deliberately not
    returned, and not returned as a fallback either: a future ProtocolError
    message that quotes the line would otherwise start leaking it the day it
    is added.
    """
    text = str(exc)
    for prefix, reason in _REJECT_REASONS:
        if text.startswith(prefix):
            return reason
    return "malformed"


def _now_ms() -> int:
    return int(time.time() * 1000)


def _uid(*parts: Any) -> str:
    import hashlib

    return hashlib.sha256(
        "\x00".join(str(p) for p in parts).encode("utf-8")
    ).hexdigest()[:32]


#: Same cap the emitting side applies; the receiver cannot assume the sender did.
MAX_PAYLOAD_CHARS = 2048


def _number(value: Any) -> Optional[float]:
    """A finite int/float, else None. Booleans are ints in Python; not here."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        value = float(value)
    except OverflowError:
        return None
    return value if value == value and abs(value) != float("inf") else None


def _message_time(value: Any) -> int:
    """A message's time_ms: an int, or a float with no fraction; else now.

    A float used to pass straight through and fail validation, dropping the
    event, while socd stored the same message at "now". Both collectors now
    read it the same way (socd: ocsf::message_time_ms). Out-of-range values
    are still clamped and flagged downstream by clamp_event_time.
    """
    if isinstance(value, bool):
        return _now_ms()
    if isinstance(value, float) and value == value and abs(value) < 9e15 \
            and value.is_integer():
        value = int(value)
    if isinstance(value, int) and value != 0:
        return value
    return _now_ms()


def _status(value: Any) -> Optional[int]:
    """An integer HTTP status in 100..599, else None. A string "200" used to
    raise TypeError in the OCSF builder and drop the event."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 100 <= value <= 599 else None


def _port(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= 65535 else None


#: The other rules an IPS packet matched (the sensor reports one primary rule
#: plus these). Sensor-supplied, so typed and bounded like every other field.
MAX_ALSO_MATCHED = 16


def _also_matched(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    names = [_text(v, 200) for v in value[:MAX_ALSO_MATCHED] if isinstance(v, str)]
    return [n for n in names if n]


def _text(value: Any, cap: int) -> Optional[str]:
    return value[:cap] if isinstance(value, str) else None


def message_to_event(message: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Convert one ingest message into an OCSF event, or None for non-events.

    Shared by this receiver and socd's Rust equivalent -- the mapping is part
    of the contract, not an implementation detail, which is why the parity
    tests compare full OCSF documents and not just verdicts.
    """
    kind = message.get("kind")
    time_ms = _message_time(message.get("time_ms"))

    if kind == protocol.KIND_HELLO:
        return None

    if kind == protocol.KIND_IPS_DETECTION:
        rule = message.get("rule") or {}
        attack = taxonomy.classify_ips_rule(rule.get("name"))
        blocked = message.get("blocked") is True
        # Every field below reaches the stored document. Untyped, a 60 KB
        # string in response_time_s became a 60 MB string via `* 1000` and was
        # stored twice -- one line grew the database by 120 MB.
        response_time_s = _number(message.get("response_time_s"))
        dst_port = _port(message.get("dst_port"))
        payload = _text(message.get("payload"), MAX_PAYLOAD_CHARS)
        event = build_detection_finding(
            time_ms=time_ms,
            finding_uid=identity.detection_uid(
                source="ips", rule_name=rule.get("name"),
                src_ip=message.get("src_ip"), dst_port=dst_port,
                time_ms=time_ms, payload=payload),
            title=rule.get("name") or "IPS detection",
            attack=attack,
            src_ip=message.get("src_ip"),
            dst_port=dst_port,
            rule_name=rule.get("name"),
            rule_pattern=rule.get("pattern"),
            payload=payload,
            blocked=blocked,
            response_time_ms=(response_time_s * 1000) if response_time_s is not None else None,
            firewall_rule=(f"DROP {message['src_ip']}"
                           if blocked and message.get("src_ip") else None),
            source="ips",
        )
        also = _also_matched(message.get("also_matched"))
        if also:
            event.setdefault("unmapped", {})["also_matched"] = also
        return event

    if kind == protocol.KIND_HTTP_ACTIVITY:
        attack = taxonomy.classify_labctl_label(message.get("attack_label"))
        if attack is None:
            severity = Severity.INFORMATIONAL
            action, disposition, is_alert = ActionId.ALLOWED, DispositionId.ALLOWED, False
        else:
            severity = attack.severity_id
            action, disposition, is_alert = ActionId.OBSERVED, DispositionId.ALLOWED, True
        return build_http_activity(
            time_ms=time_ms,
            src_ip=message.get("src_ip"),
            method=message.get("method"),
            path=message.get("path"),
            status_code=_status(message.get("status_code")),
            response_size=message.get("response_size") or 0,
            user_agent=message.get("user_agent") or "",
            referrer=message.get("referrer") or "",
            target=message.get("target"),
            severity_id=severity,
            attack=attack,
            action_id=action,
            disposition_id=disposition,
            is_alert=is_alert,
            source="labctl",
        )

    return None


class IngestReceiver:
    """Threaded NDJSON receiver writing OCSF into the store.

    Everything this class emits about itself -- binds, connections,
    rejections, shed clients, buffer caps -- goes to `logging`, never to
    stdout. It is a library object with no terminal of its own: the only
    process that knows whether a human is watching is the CLI that started
    it, and that is where the `print()` calls live. See the comment above
    `cmd_listen` in cli.py for where exactly the line is drawn.

    Rejections carry a correlation id and a byte count and never the line
    that was rejected; see `_consume`.
    """

    def __init__(
        self,
        db_path: str,
        host: str = protocol.DEFAULT_HOST,
        port: int = protocol.DEFAULT_PORT,
        max_clients: int = 8,
        on_event: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> None:
        self.db_path = db_path
        self.host = host
        self.port = port
        self.max_clients = max_clients
        self.on_event = on_event

        self._server: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        #: Open connection -> monotonic time it last sent anything. Used to
        #: evict the idlest client when every slot is taken.
        self._last_data: dict[socket.socket, float] = {}

        self.received = 0
        self.stored = 0
        self.rejected = 0
        #: Accepted, mapped, and already present under the same uid. Every
        #: received message must land in exactly one of these four counters.
        self.duplicate = 0

    # -- lifecycle ---------------------------------------------------------

    def bind(self) -> int:
        """Bind and listen. Returns the bound port (useful when port=0)."""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Localhost by default. A collector that ingests attacker-controlled
        # payloads should not accept them from the network -- but this is the
        # default, not an enforcement: `self.host` comes from --host or
        # SOC_INGEST_HOST and is not validated, so `--host 0.0.0.0` binds an
        # unauthenticated, unrate-limited JSON collector to every interface.
        # The earlier wording here read as a guarantee.
        server.bind((self.host, self.port))
        server.listen(self.max_clients)
        server.settimeout(0.2)
        self._server = server
        # Record the *bound* port: port=0 asks the OS to pick one, which is how
        # the tests avoid colliding with a collector the user is actually running.
        self.port = server.getsockname()[1]
        _log.info("ingest receiver listening on %s:%d -> %s (max_clients=%d)",
                  self.host, self.port, self.db_path, self.max_clients)
        if self.host not in ("127.0.0.1", "localhost", "::1"):
            # Not a refusal -- `bind()` honours what it was given. But an
            # unauthenticated JSON collector reachable off-box is worth a
            # line in the log of the box it happened on.
            _log.warning(
                "bound to %s, which is not loopback: this collector has no "
                "authentication and no rate limit", self.host)
        return self.port

    def serve_forever(self) -> None:
        if self._server is None:
            self.bind()
        assert self._server is not None
        while not self._stop.is_set():
            try:
                conn, peer = self._server.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                # Closed by stop(): leave. Anything else (EMFILE is the
                # likely one) is transient; breaking here ended the accept
                # loop for good while `cmd_listen` kept printing counters,
                # and the kernel backlog kept the healthcheck passing.
                if self._stop.is_set() or self._server is None:
                    break
                _log.error("accept failed: %s", exc.strerror or type(exc).__name__)
                time.sleep(0.1)
                continue
            self._threads = [t for t in self._threads if t.is_alive()]
            cid = new_correlation_id()
            log = bind(_log, cid)
            if len(self._threads) >= self.max_clients and self._evict_idlest(log):
                # Give the evicted handler a moment to leave its slot.
                deadline = time.monotonic() + 1.5
                while (time.monotonic() < deadline and
                       len([t for t in self._threads if t.is_alive()]) >= self.max_clients):
                    time.sleep(0.02)
                self._threads = [t for t in self._threads if t.is_alive()]
            if len(self._threads) >= self.max_clients:
                # Shedding a sensor is a loss of telemetry, so it is a
                # warning rather than a note: whatever that client was about
                # to send is gone, and nothing downstream will show a gap.
                log.warning(
                    "refused connection from %s:%s -- %d of %d client slots "
                    "in use",
                    peer[0], peer[1], len(self._threads), self.max_clients)
                conn.close()
                continue
            log.debug("accepted connection from %s:%s", peer[0], peer[1])
            thread = threading.Thread(target=self._handle, args=(conn, cid),
                                      daemon=True)
            thread.start()
            self._threads.append(thread)

    #: A client silent this long may be evicted -- only when every slot is
    #: taken. Without it, eight connections that never sent anything held
    #: every slot forever and locked every real sensor out. Not a plain idle
    #: timeout: what a sensor sends after the server's close, before it
    #: notices, is lost without an error, so idle sensors are left alone until
    #: the slots are actually needed.
    EVICT_IDLE_SECONDS = 30.0

    def _evict_idlest(self, log) -> bool:
        now = time.monotonic()
        candidates = [(seen, conn) for conn, seen in list(self._last_data.items())
                      if now - seen >= self.EVICT_IDLE_SECONDS]
        if not candidates:
            return False
        seen, conn = min(candidates, key=lambda pair: pair[0])
        log.warning("all %d client slots in use; evicting a connection idle "
                    "for %.0fs", self.max_clients, now - seen)
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        return True

    def start(self) -> int:
        port = self.bind()
        self._accept_thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._accept_thread.start()
        return port

    def stop(self, timeout: float = 2.0) -> None:
        """Stop accepting and release the port before returning.

        Joining the accept loop matters: without it, stop() returns while the
        thread is still inside accept() holding the listening socket, and an
        immediate rebind of the same port fails with EADDRINUSE. That is not
        just a test annoyance -- restarting the collector on a fixed port is
        the normal operational case.
        """
        self._stop.set()
        _log.info("ingest receiver stopping: %d received, %d stored, "
                  "%d duplicate, %d rejected",
                  self.received, self.stored, self.duplicate, self.rejected)
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=timeout)
            self._accept_thread = None
        if self._server is not None:
            try:
                self._server.close()
            finally:
                self._server = None

    def __enter__(self) -> "IngestReceiver":
        self.start()
        return self

    def wait_for(self, count: int, timeout: float = 3.0) -> bool:
        """Block until `count` events are stored, or timeout.

        Needed because the protocol is fire-and-forget: a test that sends and
        immediately asserts would race the receiver thread.
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.stored >= count:
                return True
            time.sleep(0.01)
        return False

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    # -- per-connection ----------------------------------------------------

    def _handle(self, conn: socket.socket, cid: Optional[str] = None) -> None:
        # One store handle per connection: SQLite connections are not
        # thread-safe to share, and opening per connection is cheap.
        log = bind(_log, cid or new_correlation_id())
        store = EventStore(self.db_path)
        buffer = b""
        lines = 0
        self._last_data[conn] = time.monotonic()
        try:
            conn.settimeout(1.0)
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                self._last_data[conn] = time.monotonic()
                buffer += chunk

                # A client that never sends a newline would otherwise grow this
                # buffer without bound. Drop the connection instead.
                if len(buffer) > protocol.MAX_LINE_BYTES * 2:
                    self.rejected += 1
                    # The byte count, not the bytes. A client that sends
                    # 128 KB without a newline is sending something we have
                    # decided not to keep; echoing it into the log would keep
                    # it after all, in the one place nobody thinks to audit.
                    log.warning(
                        "dropped client after %d buffered bytes with no "
                        "newline (cap %d)",
                        len(buffer), protocol.MAX_LINE_BYTES * 2)
                    break

                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    self._consume(line, store, log)
                    lines += 1
        finally:
            log.debug("connection closed after %d line(s)", lines)
            self._last_data.pop(conn, None)
            store.close()
            conn.close()

    def _consume(self, line: bytes, store: EventStore,
                 log: Optional[Any] = None) -> None:
        if log is None:
            log = _log
        if not line.strip():
            return
        self.received += 1
        try:
            message = protocol.decode(line)
        except protocol.ProtocolError as exc:
            # Malformed input from a sensor is a sensor bug, not a reason to
            # drop the connection -- skip the line and keep reading.
            self.rejected += 1
            # Neither the line nor `str(exc)` is logged. ProtocolError
            # messages quote what they rejected -- `unknown kind 'hunter2'`
            # for `{"kind":"hunter2"}` -- so the exception text is as
            # attacker-controlled as the line itself. The length and the
            # failure mode are what a sensor-side bug is diagnosed from, and
            # they are safe.
            log.warning("rejected a malformed line (%d bytes): %s",
                        len(line), _reject_reason(exc))
            return

        if message.get("kind") == protocol.KIND_OPS:
            # Typed and guarded like the event path below. Unguarded, a
            # time_ms of 1e30 (OverflowError) or a list in `message`
            # (sqlite3.ProgrammingError) killed this connection's thread, and
            # the next valid line on the socket was never stored.
            time_ms = message.get("time_ms")
            if isinstance(time_ms, bool) or not isinstance(time_ms, int) \
                    or not 0 < time_ms < 2**62:
                time_ms = _now_ms()
            src_ip = message.get("src_ip")
            try:
                store.insert_ops({
                    "uid": _uid("ops", message.get("message"), message.get("time_ms")),
                    "time_ms": time_ms,
                    "source": "ips",
                    "level": str(message.get("level", "INFO"))[:16],
                    "kind": str(message.get("ops_kind", "info"))[:64],
                    "src_ip": src_ip[:64] if isinstance(src_ip, str) else None,
                    "message": str(message.get("message", ""))[:4096],
                    "raw": line.decode("utf-8", "replace"),
                })
            except Exception as exc:  # noqa: BLE001 - one bad message must not kill the receiver
                self.rejected += 1
                log.warning("store refused an ops record: %s", type(exc).__name__)
                return
            self.stored += 1
            return

        try:
            event = message_to_event(message)
        except Exception as exc:  # noqa: BLE001 - one bad message must not kill the receiver
            self.rejected += 1
            # Type name only, and no traceback. A mapper raising
            # `ValueError("bad path /login?pw=...")` would put the payload in
            # the log through the exception text, which is the leak this
            # whole audit is about.
            log.warning("mapping failed for a %s message: %s",
                        message.get("kind"), type(exc).__name__)
            return
        if event is None:
            return

        event["metadata"]["uid"] = (
            event.get("finding_info", {}).get("uid")
            or identity.http_activity_uid(
                source=event["metadata"].get("log_provider", "unknown"),
                time_ms=event["time"],
                src_ip=(event.get("src_endpoint") or {}).get("ip"),
                method=(event.get("http_request") or {}).get("http_method"),
                path=((event.get("http_request") or {}).get("url") or {}).get("path"),
                status_code=(event.get("http_response") or {}).get("code"),
                user_agent=(event.get("http_request") or {}).get("user_agent"),
                response_size=(event.get("http_response") or {}).get("length"),
                referrer=(event.get("http_request") or {}).get("referrer"),
                target=(event.get("dst_endpoint") or {}).get("hostname"),
            )
        )

        # The insert is INSIDE this guard, not after it. It used to sit
        # outside, so a value SQLite refuses to bind -- an integer wider than
        # 8 bytes, which `validate()` accepts because it only checks
        # isinstance(int) -- raised OverflowError past the `except Exception`
        # whose comment reads "one bad message must not kill the receiver".
        # That killed the connection handler, and every event still queued
        # behind it on that connection was lost with no counter moving.
        try:
            inserted = store.insert(event)
        except (OverflowError, ValueError, sqlite3.Error) as exc:
            self.rejected += 1
            log.warning("store refused a %s event: %s",
                        event.get("class_name"), type(exc).__name__)
            return

        if inserted:
            self.stored += 1
            # `safe_summary` rather than the message: an ips_detection
            # message carries the payload that fired the rule, and that is
            # the field this line would otherwise copy into the log at DEBUG
            # -- which is the level anyone chasing a problem turns on.
            log.debug("stored %s", safe_kv(message))
        else:
            # Not an error, and not silence either. `insert` returns False
            # when the uid already exists, which is a genuine duplicate on a
            # replay -- but it is also what a uid collision looks like, and
            # for a long time that was 18 of every 20 brute-force attempts.
            # Counted so `received - stored - duplicate - rejected` is always
            # zero and a collapse can never hide in the gap.
            self.duplicate += 1
            # Debug, not info: a replayed backfill makes this the most
            # common outcome there is, and an INFO line per duplicate would
            # bury everything else.
            log.debug("duplicate uid, event not stored")

        if self.on_event is not None:
            self.on_event(event)
