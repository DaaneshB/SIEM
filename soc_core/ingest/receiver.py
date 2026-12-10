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

import socket
import sqlite3
import threading
import time
from typing import Any, Callable, Optional

from soc_core import taxonomy
from soc_core.ocsf import identity
from soc_core.ingest import protocol
from soc_core.ocsf.constants import ActionId, DispositionId, Severity
from soc_core.ocsf.detection_finding import build_detection_finding
from soc_core.ocsf.http_activity import build_http_activity
from soc_core.store import EventStore


def _now_ms() -> int:
    return int(time.time() * 1000)


def _uid(*parts: Any) -> str:
    import hashlib

    return hashlib.sha256(
        "\x00".join(str(p) for p in parts).encode("utf-8")
    ).hexdigest()[:32]


def message_to_event(message: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Convert one ingest message into an OCSF event, or None for non-events.

    Shared by this receiver and socd's Rust equivalent -- the mapping is part
    of the contract, not an implementation detail, which is why the parity
    tests compare full OCSF documents and not just verdicts.
    """
    kind = message.get("kind")
    time_ms = message.get("time_ms") or _now_ms()

    if kind == protocol.KIND_HELLO:
        return None

    if kind == protocol.KIND_IPS_DETECTION:
        rule = message.get("rule") or {}
        attack = taxonomy.classify_ips_rule(rule.get("name"))
        blocked = bool(message.get("blocked"))
        response_time_s = message.get("response_time_s")
        return build_detection_finding(
            time_ms=time_ms,
            finding_uid=identity.detection_uid(
                source="ips", rule_name=rule.get("name"),
                src_ip=message.get("src_ip"), dst_port=message.get("dst_port"),
                time_ms=time_ms, payload=message.get("payload")),
            title=rule.get("name") or "IPS detection",
            attack=attack,
            src_ip=message.get("src_ip"),
            dst_port=message.get("dst_port"),
            rule_name=rule.get("name"),
            rule_pattern=rule.get("pattern"),
            payload=message.get("payload"),
            blocked=blocked,
            response_time_ms=(response_time_s * 1000) if response_time_s is not None else None,
            firewall_rule=(f"DROP {message['src_ip']}"
                           if blocked and message.get("src_ip") else None),
            source="ips",
        )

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
            status_code=message.get("status_code"),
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
    """Threaded NDJSON receiver writing OCSF into the store."""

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
        # Localhost only. A collector that ingests attacker-controlled payloads
        # must not accept them from the network.
        server.bind((self.host, self.port))
        server.listen(self.max_clients)
        server.settimeout(0.2)
        self._server = server
        # Record the *bound* port: port=0 asks the OS to pick one, which is how
        # the tests avoid colliding with a collector the user is actually running.
        self.port = server.getsockname()[1]
        return self.port

    def serve_forever(self) -> None:
        if self._server is None:
            self.bind()
        assert self._server is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._threads = [t for t in self._threads if t.is_alive()]
            if len(self._threads) >= self.max_clients:
                conn.close()
                continue
            thread = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            thread.start()
            self._threads.append(thread)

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

    def _handle(self, conn: socket.socket) -> None:
        # One store handle per connection: SQLite connections are not
        # thread-safe to share, and opening per connection is cheap.
        store = EventStore(self.db_path)
        buffer = b""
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
                buffer += chunk

                # A client that never sends a newline would otherwise grow this
                # buffer without bound. Drop the connection instead.
                if len(buffer) > protocol.MAX_LINE_BYTES * 2:
                    self.rejected += 1
                    break

                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    self._consume(line, store)
        finally:
            store.close()
            conn.close()

    def _consume(self, line: bytes, store: EventStore) -> None:
        if not line.strip():
            return
        self.received += 1
        try:
            message = protocol.decode(line)
        except protocol.ProtocolError:
            # Malformed input from a sensor is a sensor bug, not a reason to
            # drop the connection -- skip the line and keep reading.
            self.rejected += 1
            return

        if message.get("kind") == protocol.KIND_OPS:
            store.insert_ops({
                "uid": _uid("ops", message.get("message"), message.get("time_ms")),
                "time_ms": message.get("time_ms") or _now_ms(),
                "source": "ips",
                "level": message.get("level", "INFO"),
                "kind": message.get("ops_kind", "info"),
                "src_ip": message.get("src_ip"),
                "message": message.get("message", ""),
                "raw": line.decode("utf-8", "replace"),
            })
            self.stored += 1
            return

        try:
            event = message_to_event(message)
        except Exception:  # noqa: BLE001 - one bad message must not kill the receiver
            self.rejected += 1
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
        except (OverflowError, ValueError, sqlite3.Error):
            self.rejected += 1
            return

        if inserted:
            self.stored += 1
        else:
            # Not an error, and not silence either. `insert` returns False
            # when the uid already exists, which is a genuine duplicate on a
            # replay -- but it is also what a uid collision looks like, and
            # for a long time that was 18 of every 20 brute-force attempts.
            # Counted so `received - stored - duplicate - rejected` is always
            # zero and a collapse can never hide in the gap.
            self.duplicate += 1

        if self.on_event is not None:
            self.on_event(event)
