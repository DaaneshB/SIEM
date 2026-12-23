"""The listener service. Runs on a disposable box with a public IP.

Threat model, stated plainly: **this process is the target.** Every byte it
reads is chosen by someone trying to break something, and the usual way a
honeypot fails is not compromise but exhaustion -- a scanner opens ten
thousand sockets, or streams without ever sending a newline, and the honeypot
stops recording while appearing to run.

So every resource is bounded before it is used:

* connections per listener, enforced at accept time
* connections per source address, so one address cannot take every slot
* bytes per connection, enforced during the read rather than after
* seconds per connection, as a deadline across all reads -- not a per-read
  idle timeout, which a client trickling one byte at a time never trips
* bytes per log file, enforced in ObservationLog, so the disk cannot fill

None of this is hypothetical. The IPS in this same project had an unbounded
per-source table that 200,000 spoofed addresses turned into 145 MB in 0.7
seconds; the lesson transferred.
"""
from __future__ import annotations

import logging
import secrets
import socket
import threading
import time
from typing import Callable, Optional

from honeypot.protocols import HANDLERS
from honeypot.record import (
    CONNECTION_TIMEOUT_SECONDS,
    MAX_PAYLOAD_BYTES,
    Observation,
    ObservationLog,
    now_ms,
)

#: Plain `logging.getLogger`, and no import of `soc_core.logging`, on
#: purpose. deploy/honeypot-vps.sh copies `honeypot/` and `deploy/` to the
#: VPS and nothing else, so an import of `soc_core` from this package would
#: be an ImportError on the only machine this code is meant to run on.
#: Module loggers need no configuration to exist; `honeypot/__main__.py`
#: does the configuring, and uses `soc_core.logging` when it is importable.
_log = logging.getLogger(__name__)

#: Seconds spent counting bytes we have already decided not to keep. A
#: client that streams indefinitely must cost a bounded amount of time.
DRAIN_SECONDS = 2.0

#: Simultaneous connections one listener will hold. Beyond this, accept and
#: immediately close: a refused connection still tells us someone knocked,
#: and costs nothing.
MAX_CONCURRENT_PER_LISTENER = 64

#: Simultaneous connections one source address may hold on a listener.
#: Without it a single address could occupy all 64 slots and the listener
#: recorded nobody else.
MAX_CONCURRENT_PER_SOURCE = 8

#: Default service for each port. Overridable; these are the conventions.
DEFAULT_PORTS = {
    22: "ssh",
    23: "telnet",
    80: "http",
    443: "https",
    445: "smb",
    3389: "rdp",
}


class Listener:
    """One port, one service emulation, many short-lived connections."""

    def __init__(self, port: int, service: str, log: ObservationLog,
                 host: str = "0.0.0.0",
                 max_concurrent: int = MAX_CONCURRENT_PER_LISTENER,
                 max_per_source: int = MAX_CONCURRENT_PER_SOURCE) -> None:
        if service not in HANDLERS:
            raise ValueError(
                f"no handler for service {service!r}; have {sorted(HANDLERS)}")
        self.port = port
        self.service = service
        self.host = host
        self.log = log
        self.max_concurrent = max_concurrent
        self.max_per_source = max_per_source

        self.accepted = 0
        self.refused = 0
        self.recorded = 0
        #: Observations the log refused to write. Counted separately from
        #: `recorded` so the two cannot be confused with each other.
        self.lost = 0

        self._server: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._active = 0
        self._per_source: dict[str, int] = {}
        self._active_lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

    # -- lifecycle --------------------------------------------------------

    def bind(self) -> int:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.port))
        server.listen(128)
        server.settimeout(0.5)
        self._server = server
        return server.getsockname()[1]

    def start(self) -> int:
        port = self.bind()
        self.port = port
        _log.info("listener up: %s on %s:%d (max_concurrent=%d)",
                  self.service, self.host, port, self.max_concurrent)
        self._thread = threading.Thread(
            target=self._serve, name=f"honeypot-{self.service}-{port}",
            daemon=True)
        self._thread.start()
        return port

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None
        if self._server is not None:
            try:
                self._server.close()
            finally:
                self._server = None

    # -- accept loop ------------------------------------------------------

    def _serve(self) -> None:
        assert self._server is not None
        while not self._stop.is_set():
            try:
                conn, addr = self._server.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                # Closed by stop(): leave. Anything else -- EMFILE under a
                # connection flood is the likely one -- is transient, and
                # breaking here killed the listener for good while the
                # process (and so systemd) carried on as if healthy.
                if self._stop.is_set() or self._server is None:
                    break
                _log.error("%s:%d accept failed: %s", self.service, self.port,
                           exc.strerror or type(exc).__name__)
                time.sleep(0.1)
                continue

            source = addr[0]
            with self._active_lock:
                over_capacity = (
                    self._active >= self.max_concurrent
                    or self._per_source.get(source, 0) >= self.max_per_source)
                if not over_capacity:
                    self._active += 1
                    self._per_source[source] = self._per_source.get(source, 0) + 1

            self.accepted += 1
            if over_capacity:
                # Logged and counted, not recorded: no observation is written
                # for a refused connection.
                self.refused += 1
                _log.warning(
                    "%s:%d at a concurrency cap (listener %d, per source "
                    "%d), closed %s immediately",
                    self.service, self.port, self.max_concurrent,
                    self.max_per_source, addr[0])
                try:
                    conn.close()
                except OSError:
                    pass
                continue

            try:
                threading.Thread(target=self._handle, args=(conn, addr),
                                 daemon=True).start()
            except RuntimeError:
                # Cannot start a thread: give the slot back and drop the
                # connection rather than leaking the slot and the loop.
                self._release(source)
                try:
                    conn.close()
                except OSError:
                    pass

    def _release(self, source: str) -> None:
        with self._active_lock:
            self._active -= 1
            left = self._per_source.get(source, 1) - 1
            if left > 0:
                self._per_source[source] = left
            else:
                self._per_source.pop(source, None)

    def _handle(self, conn: socket.socket, addr) -> None:
        started = time.monotonic()
        #: One deadline for the whole connection. The socket timeout alone
        #: is per `recv`, so a client sending a byte every 29 seconds held a
        #: slot for as long as its 4 KB budget lasted: about 33 hours.
        deadline = started + CONNECTION_TIMEOUT_SECONDS
        # A connection id, so the lines this connection produces -- a handler
        # error and a failed write are two separate lines -- can be joined
        # under a port scan that has fifty connections open at once. Short
        # because it only has to separate what is alive at the same moment.
        cid = secrets.token_hex(4)
        log = logging.LoggerAdapter(_log, {"cid": cid})
        observation = Observation(
            service=self.service, src_ip=addr[0], src_port=addr[1],
            dst_port=self.port, time_ms=now_ms())
        buffer = bytearray()
        #: Bytes that arrived after the capture budget was spent. Counted,
        #: never stored.
        discarded = [0]

        def read(until: Optional[bytes] = None) -> bytes:
            """Read, never exceeding the per-connection budget.

            The cap is applied to the request size, not checked afterwards --
            a client that never sends a newline must not be able to grow this
            buffer without limit while we wait for one.
            """
            chunks = bytearray()
            while len(buffer) + len(chunks) < MAX_PAYLOAD_BYTES:
                remaining = MAX_PAYLOAD_BYTES - len(buffer) - len(chunks)
                left = deadline - time.monotonic()
                if left <= 0:
                    observation.detail["timed_out"] = "true"
                    break
                try:
                    conn.settimeout(left)
                    chunk = conn.recv(min(2048, remaining))
                except (socket.timeout, OSError):
                    break
                if not chunk:
                    break
                chunks.extend(chunk)
                if until is not None and until in chunks:
                    break
                if until is None:
                    break
            buffer.extend(chunks)
            if len(buffer) >= MAX_PAYLOAD_BYTES:
                observation.truncated = True
            return bytes(chunks)

        def _drain() -> None:
            """Count what we are not keeping, then stop.

            Without this the record said `bytes_received: 2048,
            truncated: false` for a client that had sent 1.1 MB -- because
            the handler read one buffer and returned, and nothing looked at
            what was still arriving. An operator reading that record would
            conclude a scanner sent a small request. The honeypot's own
            numbers have to be honest about what it saw, even when it is
            deliberately not storing it.

            Bounded by DRAIN_SECONDS so a client streaming forever costs a
            fixed amount of wall clock, not an open-ended one.
            """
            deadline = time.monotonic() + DRAIN_SECONDS
            try:
                conn.settimeout(0.2)
            except OSError:
                return
            while time.monotonic() < deadline:
                try:
                    chunk = conn.recv(65536)
                except (socket.timeout, OSError):
                    return
                if not chunk:
                    return
                discarded[0] += len(chunk)

        try:
            conn.settimeout(CONNECTION_TIMEOUT_SECONDS)
            handler = HANDLERS[self.service]
            handler(conn, observation, read)
            _drain()
        except Exception as exc:  # noqa: BLE001 - a handler must never
            # take the listener down with it. Everything it touched was
            # attacker-controlled.
            observation.detail["handler_error"] = type(exc).__name__
            # Type name, no `str(exc)` and no traceback. A handler that
            # raises `UnicodeDecodeError` or a ValueError quoting the bytes
            # it choked on would otherwise put an attacker-chosen payload
            # into the log, which is the one file nobody re-reads for
            # secrets. The payload is already in the observation record,
            # which is bounded, reviewed and shipped deliberately.
            log.warning("%s handler raised %s on a connection from %s",
                        self.service, type(exc).__name__, addr[0])
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._release(addr[0])

        observation.bytes_captured = len(buffer)
        observation.bytes_received = len(buffer) + discarded[0]
        # The only definition that is true in both directions: did we keep
        # everything that arrived?
        #
        # Two earlier attempts were each wrong one way round. "Any bytes
        # discarded" flagged a connection that dropped six trailing bytes.
        # "Capture budget spent" left a 4.9 MB flood reading
        # `truncated: false`, because the HTTP handler reads one buffer and
        # returns, so the budget was never reached. Both under- or
        # over-stated what an analyst needs: is this payload complete?
        observation.truncated = (
            observation.bytes_received > observation.bytes_captured)
        observation.duration_ms = int((time.monotonic() - started) * 1000)
        observation.payload = buffer.decode("utf-8", errors="replace")
        observation.payload_hex = buffer.hex()
        # `recorded` now means written, which is what the name says and what
        # `__main__`'s status line reports. It used to be incremented
        # unconditionally, and `write()` used to raise on a full or
        # unwritable disk -- so a honeypot whose log had stopped being
        # written reported a rising observation count and said nothing.
        if self.log.write(observation):
            self.recorded += 1
            log.debug("recorded %s connection from %s:%d (%d bytes, "
                      "truncated=%s)",
                      self.service, addr[0], addr[1],
                      observation.bytes_received, observation.truncated)
        else:
            self.lost += 1
            log.error("observation from %s not written to %s -- it is lost",
                      addr[0], self.log.path)


class Honeypot:
    """A set of listeners sharing one log."""

    def __init__(self, log_path: str, host: str = "0.0.0.0") -> None:
        self.log = ObservationLog(log_path)
        self.host = host
        self.listeners: list[Listener] = []

    def add(self, port: int, service: Optional[str] = None) -> Listener:
        service = service or DEFAULT_PORTS.get(port)
        if service is None:
            raise ValueError(
                f"port {port} has no default service; name one explicitly")
        listener = Listener(port, service, self.log, host=self.host)
        self.listeners.append(listener)
        return listener

    def start(self) -> list[Listener]:
        started = []
        for listener in self.listeners:
            try:
                listener.start()
                started.append(listener)
            except OSError as exc:
                # Ports below 1024 need privilege. Report and carry on -- a
                # honeypot that refuses to run because one port is taken is
                # worse than one listening on five of six.
                #
                # Logged, not printed: this is the service telling us about
                # itself, and under systemd (how it actually runs) there is
                # no terminal reading stdout. `__main__` still prints the
                # ports that did come up, because an operator running it by
                # hand asked for that.
                _log.error("port %d (%s) could not bind: %s",
                           listener.port, listener.service, exc)
        return started

    def stop(self) -> None:
        for listener in self.listeners:
            listener.stop()

    def totals(self) -> dict[str, int]:
        return {
            "accepted": sum(l.accepted for l in self.listeners),
            "recorded": sum(l.recorded for l in self.listeners),
            "refused": sum(l.refused for l in self.listeners),
            "lost": sum(l.lost for l in self.listeners),
            "written": self.log.written,
        }
