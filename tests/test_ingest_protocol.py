"""Ingest protocol and receiver tests.

The protocol is a cross-language contract, so these tests are the
specification. `socd`'s Rust implementation is checked against the same
behaviours -- see tests/test_parity.py.
"""
from __future__ import annotations

import json
import logging
import socket
import threading
import time

import pytest

import soc_core.logging as soc_logging

from soc_core.ingest import protocol
from soc_core.ingest.protocol import (
    IngestClient,
    ProtocolError,
    http_activity_message,
    ips_detection_message,
    ops_message,
)
from soc_core.ingest.receiver import IngestReceiver, message_to_event

RULE = {"name": "SQL Injection (Union Based)", "pattern": "union select", "ports": [80]}


@pytest.fixture(autouse=True)
def _unconfigure_logging():
    """`cmd_listen` and `cmd_tail` call `soc_core.logging.configure()`.

    That sets `propagate = False` on the package loggers, which is what keeps
    a host application's root logger out of our hands -- and would also
    silence caplog for every test module that runs after this one. Undone
    around each test so the two facts stay independent.
    """
    soc_logging.reset()
    yield
    soc_logging.reset()


@pytest.fixture
def receiver(tmp_path):
    with IngestReceiver(str(tmp_path / "ingest.db"), port=0) as rx:
        yield rx


# --------------------------------------------------------------------------
# wire format
# --------------------------------------------------------------------------

def test_encode_decode_round_trip():
    message = ips_detection_message(rule=RULE, src_ip="198.51.100.9", dst_port=80,
                                    payload="GET /?q=1 union select 1", blocked=True)
    assert protocol.decode(protocol.encode(message)) == message


def test_lines_are_newline_terminated_and_single_line():
    """NDJSON: exactly one newline, at the end. A payload containing a literal
    newline must be escaped by the JSON encoder, not split across lines."""
    line = protocol.encode(ips_detection_message(
        rule=RULE, src_ip="1.2.3.4", dst_port=80, payload="a\nb\nc"))
    assert line.endswith(b"\n")
    assert line.count(b"\n") == 1


def test_unknown_kind_is_rejected_on_both_sides():
    with pytest.raises(ProtocolError):
        protocol.encode({"kind": "whatever"})
    with pytest.raises(ProtocolError):
        protocol.decode('{"kind":"whatever"}')


@pytest.mark.parametrize("line", ["", "   ", "not json", "[1,2,3]", '"a string"'])
def test_malformed_lines_are_rejected(line):
    with pytest.raises(ProtocolError):
        protocol.decode(line)


def test_oversized_message_is_refused_before_it_reaches_the_socket():
    """The payload is attacker-controlled by definition, so the bound is a
    security control rather than a performance tweak."""
    with pytest.raises(ProtocolError, match="limit"):
        protocol.encode({"kind": protocol.KIND_OPS, "message": "x" * protocol.MAX_LINE_BYTES})


def test_payload_is_truncated_on_the_wire():
    message = ips_detection_message(rule=RULE, src_ip="1.2.3.4", dst_port=80,
                                    payload="A" * 10_000)
    assert len(message["payload"]) == 2048


def test_invalid_utf8_is_rejected():
    with pytest.raises(ProtocolError, match="UTF-8"):
        protocol.decode(b'{"kind":"ops_event","message":"\xff\xfe"}')


def test_the_whole_rule_goes_on_the_wire_not_just_its_name():
    """The reason this path exists. Week 3 measured 0 of 101 findings as
    backtestable because the text log drops the pattern and the payload."""
    message = ips_detection_message(rule=RULE, src_ip="1.2.3.4", dst_port=80,
                                    payload="GET /?q=1 union select 1")
    assert message["rule"]["pattern"] == "union select"
    assert message["rule"]["ports"] == [80]
    assert "union select" in message["payload"]


# --------------------------------------------------------------------------
# client degradation
# --------------------------------------------------------------------------

def test_client_with_nothing_listening_returns_false_and_does_not_raise():
    """A sensor on the packet path must never see an exception from telemetry."""
    client = IngestClient("ips", port=1)  # port 1: nothing will be there
    assert client.connected() is False
    assert client.send(ips_detection_message(rule=RULE, src_ip="1.2.3.4", dst_port=80)) is False


def test_client_reconnects_after_the_collector_restarts(tmp_path):
    """The documented guarantee is at-most-once with a small bounded loss.

    Measured: a restart costs two messages before delivery resumes, because
    the RST that reveals the dead socket takes a round-trip to arrive. The
    first version of this test asserted one, which is what the code looks
    like it should do -- running it produced the real number.
    """
    first = IngestReceiver(str(tmp_path / "a.db"), port=0)
    port = first.start()
    client = IngestClient("ips", port=port)
    assert client.send(ips_detection_message(rule=RULE, src_ip="1.2.3.4", dst_port=80,
                                             time_ms=1_780_000_000_000))
    assert first.wait_for(1)
    first.stop()

    second = IngestReceiver(str(tmp_path / "b.db"), port=port)
    second.start()
    try:
        import time as _time

        # Poll for delivery instead of sleeping a fixed amount after each
        # send. A constant sleep makes the *send count* depend on machine
        # load: under load the event lands after the sleep window and the loop
        # burns another send, so the bound assertion fails for a reason that
        # has nothing to do with the protocol.
        delivered_after = None
        for i in range(6):
            client.send(ips_detection_message(rule=RULE, src_ip="5.6.7.8", dst_port=80,
                                              time_ms=1_780_000_001_000 + i))
            deadline = _time.time() + 2.0
            while _time.time() < deadline and second.stored < 1:
                _time.sleep(0.02)
            if second.stored >= 1:
                delivered_after = i
                break
        assert delivered_after is not None, "must recover within a few messages"
        assert delivered_after <= 3, (
            f"loss should be bounded; took {delivered_after + 1} sends")
    finally:
        second.stop()
        client.close()


def test_client_detects_a_closed_collector_before_sending(tmp_path):
    """A write into a half-closed socket succeeds locally, so staleness has to
    be checked before the send rather than inferred from its result."""
    rx = IngestReceiver(str(tmp_path / "c.db"), port=0)
    port = rx.start()
    client = IngestClient("ips", port=port)
    assert client.connected()
    rx.stop()

    # Poll rather than sleeping a fixed 0.15s. The FIN has to traverse the
    # loopback and be reaped by the kernel before the socket reads as closed,
    # and on a loaded machine that can exceed any constant you pick -- which
    # made this the one test that could fail a clean run for no reason.
    import time as _time

    deadline = _time.time() + 20.0
    while _time.time() < deadline:
        if client._peer_gone():
            break
        _time.sleep(0.02)
    assert client._peer_gone() is True


# --------------------------------------------------------------------------
# receiver
# --------------------------------------------------------------------------

def test_receiver_stores_an_ips_detection_with_its_payload(receiver, tmp_path):
    from soc_core.store import EventStore

    with IngestClient("ips", port=receiver.port) as client:
        assert client.send(ips_detection_message(
            rule=RULE, src_ip="198.51.100.23", dst_port=80,
            payload="GET /s?q=1 union select 1,2,3", blocked=True,
            response_time_s=0.0012, time_ms=1_780_000_000_000))
    assert receiver.wait_for(1)

    with EventStore(receiver.db_path) as store:
        event = store.query(limit=1)[0]
    assert event["class_uid"] == 2004
    assert event["disposition"] == "Blocked"
    assert "union select" in event["evidences"][0]["data"]["payload"]
    assert "signature:union select" in event["finding_info"]["data_sources"]


def test_receiver_stores_http_activity(receiver):
    from soc_core.store import EventStore

    with IngestClient("labctl", port=receiver.port) as client:
        client.send(http_activity_message(
            src_ip="198.51.100.23", method="GET", path="/s?q=1 union select 1",
            status_code=500, user_agent="sqlmap/1.7", target="juice-shop",
            attack_label="SQL Injection Attempt", time_ms=1_780_000_000_000))
    assert receiver.wait_for(1)

    with EventStore(receiver.db_path) as store:
        stats = store.stats()
    assert stats["by_attack_class"] == {"sqli": 1}


def test_receiver_stores_ops_events_separately(receiver):
    from soc_core.store import EventStore

    with IngestClient("ips", port=receiver.port) as client:
        client.send(ops_message(level="ERROR", kind="block_failure",
                                message="Failed to block IP: 203.0.113.250",
                                time_ms=1_780_000_000_000))
    assert receiver.wait_for(1)

    with EventStore(receiver.db_path) as store:
        assert store.count() == 0, "ops events must not inflate the event count"
        assert len(store.ops_events()) == 1


def test_receiver_is_idempotent_for_identical_messages(receiver):
    from soc_core.store import EventStore

    message = ips_detection_message(rule=RULE, src_ip="1.2.3.4", dst_port=80,
                                    payload="union select", time_ms=1_780_000_000_000)
    with IngestClient("ips", port=receiver.port) as client:
        for _ in range(5):
            client.send(message)
    receiver.wait_for(1)

    with EventStore(receiver.db_path) as store:
        assert store.count() == 1


def test_receiver_skips_a_malformed_line_without_dropping_the_connection(receiver):
    """A sensor bug should cost one event, not the whole stream."""
    sock = socket.create_connection((protocol.DEFAULT_HOST, receiver.port), timeout=1)
    try:
        sock.sendall(b"{not json}\n")
        sock.sendall(protocol.encode(ips_detection_message(
            rule=RULE, src_ip="1.2.3.4", dst_port=80, time_ms=1_780_000_000_000)))
        assert receiver.wait_for(1)
    finally:
        sock.close()
    assert receiver.rejected == 1
    assert receiver.stored == 1


def test_receiver_drops_a_client_that_never_sends_a_newline(receiver):
    """Otherwise one client can grow the read buffer without bound."""
    sock = socket.create_connection((protocol.DEFAULT_HOST, receiver.port), timeout=2)
    try:
        sock.sendall(b"x" * (protocol.MAX_LINE_BYTES * 2 + 100))
        sock.settimeout(2.0)
        # The receiver closes the connection; recv returns b"" or errors.
        try:
            assert sock.recv(16) == b""
        except OSError:
            pass
    finally:
        sock.close()


def test_receiver_handles_several_messages_in_one_packet(receiver):
    """TCP does not preserve message boundaries, so the receiver must split on
    newlines rather than assuming one recv() is one message."""
    from soc_core.store import EventStore

    lines = b"".join(
        protocol.encode(ips_detection_message(
            rule=RULE, src_ip=f"198.51.100.{i}", dst_port=80,
            time_ms=1_780_000_000_000 + i))
        for i in range(10)
    )
    sock = socket.create_connection((protocol.DEFAULT_HOST, receiver.port), timeout=1)
    try:
        sock.sendall(lines)
        assert receiver.wait_for(10)
    finally:
        sock.close()

    with EventStore(receiver.db_path) as store:
        assert store.count() == 10


def test_receiver_handles_a_message_split_across_packets(receiver):
    line = protocol.encode(ips_detection_message(
        rule=RULE, src_ip="1.2.3.4", dst_port=80,
        payload="union select 1,2,3", time_ms=1_780_000_000_000))
    sock = socket.create_connection((protocol.DEFAULT_HOST, receiver.port), timeout=1)
    try:
        sock.sendall(line[:20])
        sock.sendall(line[20:])
        assert receiver.wait_for(1)
    finally:
        sock.close()


def test_receiver_binds_localhost_only(tmp_path):
    """A collector ingesting attacker-controlled payloads must not accept them
    from the network."""
    # Not "/tmp/...": that is not a path on Windows. The store is never
    # opened here anyway, but the literal made the test platform-specific
    # for no reason.
    rx = IngestReceiver(str(tmp_path / "never-used.db"), port=0)
    rx.bind()
    try:
        assert rx._server.getsockname()[0] == "127.0.0.1"
    finally:
        rx.stop()


def test_hello_carries_the_protocol_version(receiver):
    """So a mismatched sensor/collector pair is visible rather than producing
    quietly-dropped events."""
    assert protocol.hello("ips")["protocol"] == protocol.PROTOCOL_VERSION


def test_message_to_event_ignores_hello():
    assert message_to_event(protocol.hello("ips")) is None


# ---------------------------------------------------------------------------
# The `listen` subcommand
# ---------------------------------------------------------------------------

def test_listen_is_reachable_from_the_cli(tmp_path, monkeypatch):
    """`IngestReceiver` existed before any way to start it did.

    Nothing outside the test suite could run it, so the live push path both
    sensors are written to use had no entry point at all -- and backfill
    covered for the gap well enough that the dashboard filled up either way,
    which is why it went unnoticed.
    """
    import socket
    import threading
    import time as _time

    from soc_core.ingest import cli as ingest_cli

    db = str(tmp_path / "listen.db")
    stop = threading.Event()
    bound: dict[str, int] = {}

    # Drive cmd_listen on a thread, then interrupt it the way Ctrl+C would.
    real_sleep = _time.sleep

    def fake_sleep(_seconds):
        if stop.is_set():
            raise KeyboardInterrupt
        real_sleep(0.01)

    monkeypatch.setattr(ingest_cli.time, "sleep", fake_sleep)

    result: dict[str, int] = {}

    def run():
        result["code"] = ingest_cli.main(
            ["--db", db, "listen", "--port", "0", "--interval", "0.01"])

    # Port 0 means the kernel picks one, so this cannot collide with a real
    # collector or with a parallel test run.
    receiver_port: list[int] = []
    original_start = ingest_cli.IngestReceiver.start

    def capturing_start(self):
        port = original_start(self)
        receiver_port.append(port)
        return port

    monkeypatch.setattr(ingest_cli.IngestReceiver, "start", capturing_start)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    for _ in range(200):
        if receiver_port:
            break
        real_sleep(0.01)
    assert receiver_port, "the receiver never reported a bound port"
    bound["port"] = receiver_port[0]

    # Built with the protocol's own helper rather than a hand-written dict,
    # so this tests the collector and not my guess at the wire format. The
    # first version of this test invented a shape and the receiver rejected
    # it -- which is the receiver being right.
    message = protocol.ips_detection_message(
        rule={"name": "SQL Injection (Union Based)", "pattern": "union select"},
        src_ip="198.51.100.44",
        dst_port=80,
        payload="GET /?id=1 UNION SELECT 1",
        blocked=True,
        response_time_s=0.0001,
        time_ms=int(_time.time() * 1000),
    )
    with socket.create_connection(("127.0.0.1", bound["port"]), timeout=5) as sock:
        sock.sendall(protocol.encode(message))
        # Half-close so the receiver's reader sees EOF and processes the
        # buffered line immediately. Without it the test raced the socket
        # teardown -- harmlessly on Linux, and not on Windows, where it
        # reported "a pushed event did not reach the store".
        sock.shutdown(socket.SHUT_WR)
        try:
            sock.recv(1)
        except OSError:
            pass

    from soc_core.store import EventStore
    deadline = _time.time() + 5
    stored = 0
    while _time.time() < deadline:
        with EventStore(db) as store:
            stored = store.count()
        if stored:
            break
        real_sleep(0.05)

    stop.set()
    thread.join(timeout=5)
    assert stored == 1, "a pushed event did not reach the store"
    assert result.get("code") == 0


def test_listen_reports_a_port_it_cannot_bind(tmp_path, capsys):
    """A collector that cannot bind must say so and exit non-zero, not look
    like it started. Two of these running on one port is an ordinary mistake
    when restarting the stack."""
    import socket

    from soc_core.ingest import cli as ingest_cli

    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    port = blocker.getsockname()[1]
    try:
        code = ingest_cli.main(
            ["--db", str(tmp_path / "x.db"), "listen", "--port", str(port)])
    finally:
        blocker.close()
    assert code == 1
    assert "cannot listen" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Event identity, and the counters that make a loss visible
# ---------------------------------------------------------------------------

def test_the_live_path_and_the_file_path_agree(tmp_path):
    """A brute force must be as detectable over the socket as from a log.

    The receiver's HTTP uid used four fields -- class, time, source ip, path.
    An access log has one-second resolution, so over the socket that reduced
    to (ip, path, second): 20 POSTs to /login from one address in two seconds
    stored as 2, the threshold rule saw 2 where it fires at 8, and the one
    200 that meant the attacker got in lost a tie against a 401 and was
    discarded. 18 events vanished with no counter moving.
    """
    import socket as _socket

    from soc_core.ingest.receiver import IngestReceiver
    from soc_core.mappers import labctl as labctl_mapper
    from soc_core.store import EventStore

    rows = [(i, 200 if i == 19 else 401, 120 + i) for i in range(20)]
    lines = [f'203.0.113.9 - - [09/Dec/2026:19:00:0{i // 10} +0000] '
             f'"POST /login HTTP/1.1" {status} {size} "-" "hydra/9.5"\n'
             for i, status, size in rows]
    log = tmp_path / "access.log"
    log.write_text("".join(lines), encoding="utf-8")

    with EventStore(str(tmp_path / "file.db")) as store:
        result = store.insert_many(
            labctl_mapper.map_file(str(log), target="juice-shop"))
        file_rows = store.count()
        file_evidence = len(
            store.threshold_candidates(field="src_ip").get("203.0.113.9", []))

    live_db = str(tmp_path / "live.db")
    receiver = IngestReceiver(live_db, port=0)
    port = receiver.start()
    try:
        messages = [
            protocol.http_activity_message(
                src_ip="203.0.113.9", method="POST", path="/login",
                status_code=status, response_size=size,
                user_agent="hydra/9.5", target="juice-shop",
                time_ms=(1796000000 + (i // 10)) * 1000)
            for i, status, size in rows]
        with _socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            for message in messages:
                sock.sendall(protocol.encode(message))
            sock.shutdown(_socket.SHUT_WR)
            try:
                sock.recv(1)
            except OSError:
                pass
        assert receiver.wait_for(len(messages), timeout=10)
    finally:
        receiver.stop()

    with EventStore(live_db) as store:
        live_rows = store.count()
        live_evidence = len(
            store.threshold_candidates(field="src_ip").get("203.0.113.9", []))
        statuses = [r.get("http_response", {}).get("code")
                    for r in store.query(limit=100)]

    assert file_rows == result.read == 20
    assert live_rows == file_rows, (
        f"live push stored {live_rows}, the file path stored {file_rows}")
    assert live_evidence == file_evidence == 20, (
        "the threshold rule fires at 8 in 60s; it must see every attempt")
    assert 200 in statuses, "the successful login was discarded"


def test_every_received_event_lands_in_exactly_one_counter(tmp_path):
    """received = stored + duplicate + rejected, always.

    `duplicate` exists because it used to be an unnamed gap. The collector
    printed received, stored and rejected; a uid collapse fell between them,
    so eighteen dropped events looked like nothing at all.
    """
    import socket as _socket
    import time as _time

    from soc_core.ingest.receiver import IngestReceiver

    receiver = IngestReceiver(str(tmp_path / "counters.db"), port=0)
    port = receiver.start()
    try:
        message = protocol.http_activity_message(
            src_ip="198.51.100.5", method="GET", path="/", status_code=200,
            response_size=10, user_agent="curl/8", target="t",
            time_ms=1796000000000)
        with _socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            for _ in range(3):                      # the same event 3 times
                sock.sendall(protocol.encode(message))
            poison = dict(message)
            poison["time_ms"] = 2 ** 70             # wider than SQLite accepts
            sock.sendall(protocol.encode(poison))
            sock.shutdown(_socket.SHUT_WR)
            try:
                sock.recv(1)
            except OSError:
                pass
        receiver.wait_for(1, timeout=10)
        _time.sleep(1)
    finally:
        receiver.stop()

    assert receiver.received == 4
    assert receiver.stored == 1
    assert receiver.duplicate == 2
    assert receiver.rejected == 1
    assert (receiver.received - receiver.stored
            - receiver.duplicate - receiver.rejected) == 0


def test_an_unbindable_value_does_not_kill_the_connection(tmp_path):
    """The insert used to sit outside the `except Exception` whose comment
    reads "one bad message must not kill the receiver" -- so an integer wider
    than SQLite accepts raised past the guard, took the handler thread with
    it, and silently dropped every event still queued on that connection."""
    import socket as _socket
    import time as _time

    from soc_core.ingest.receiver import IngestReceiver
    from soc_core.store import EventStore

    db = str(tmp_path / "poison.db")
    receiver = IngestReceiver(db, port=0)
    port = receiver.start()

    def good(i):
        return protocol.http_activity_message(
            src_ip=f"203.0.113.{i}", method="GET", path="/x", status_code=200,
            response_size=10, user_agent="curl/8", target="t",
            time_ms=1796000000000 + i)

    try:
        with _socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(protocol.encode(good(1)))
            _time.sleep(0.2)
            poison = dict(good(99))
            poison["time_ms"] = 2 ** 70
            sock.sendall(protocol.encode(poison))
            _time.sleep(0.2)
            for i in range(2, 7):
                sock.sendall(protocol.encode(good(i)))
            sock.shutdown(_socket.SHUT_WR)
            try:
                sock.recv(1)
            except OSError:
                pass
        assert receiver.wait_for(6, timeout=10), "events after the poison line were lost"
    finally:
        receiver.stop()

    with EventStore(db) as store:
        assert store.count() == 6
    assert receiver.rejected == 1


# ---------------------------------------------------------------------------
# What the receiver says about itself, and where it says it
#
# The receiver is a library object with no terminal: diagnostics go to
# `logging` and nothing it emits may reach stdout. The CLI that starts it is
# the only thing allowed to print, which is asserted in the two stdout tests
# at the end of this section.
# ---------------------------------------------------------------------------

#: A password a scanner might actually try, distinctive enough that a
#: substring search for it cannot match anything incidental.
SECRET = "Tr0ub4dor-&3-xkcd-correct-horse"


def _at_debug(caplog):
    """Capture everything the receiver emits, down to DEBUG.

    The strictest setting on purpose: a credential leak that only appears
    with SOC_LOG_LEVEL=DEBUG is still a credential leak, and DEBUG is what
    gets turned on when someone is chasing a problem.
    """
    caplog.set_level(logging.DEBUG, logger="soc_core.ingest.receiver")
    return caplog


def test_a_shed_client_is_logged_as_a_warning(tmp_path, caplog):
    """Dropping a sensor at the client cap loses telemetry silently.

    Nothing downstream shows the gap -- the events were never received, so no
    counter moves and no dashboard panel changes. The log line is the only
    trace there is, which is why it is a warning and not a debug note.
    """
    _at_debug(caplog)
    with IngestReceiver(str(tmp_path / "shed.db"), port=0, max_clients=1) as rx:
        first = socket.create_connection(("127.0.0.1", rx.port), timeout=2)
        try:
            first.sendall(protocol.encode(protocol.hello("ips")))
            time.sleep(0.3)
            second = socket.create_connection(("127.0.0.1", rx.port), timeout=2)
            time.sleep(0.5)
            second.close()
        finally:
            first.close()

    shed = [r for r in caplog.records
            if "refused connection" in r.getMessage()]
    assert shed, f"no shed-client line in {[r.getMessage() for r in caplog.records]}"
    assert shed[0].levelno == logging.WARNING
    assert "client slots" in shed[0].getMessage()


def test_a_rejected_line_is_logged_with_its_size_and_not_its_body(receiver, caplog):
    _at_debug(caplog)
    sock = socket.create_connection(("127.0.0.1", receiver.port), timeout=2)
    try:
        sock.sendall(b'{"kind":"not-a-kind"}\n')
        time.sleep(0.5)
    finally:
        sock.close()

    rejected = [r for r in caplog.records
                if "rejected a malformed line" in r.getMessage()]
    assert rejected, "a rejected line produced no log record"
    assert rejected[0].levelno == logging.WARNING
    message = rejected[0].getMessage()
    assert "21 bytes" in message
    assert "unknown message kind" in message
    # The rejected kind is attacker-chosen text; the reason is drawn from a
    # closed vocabulary instead.
    assert "not-a-kind" not in message


def test_a_credential_bearing_record_never_reaches_the_log(receiver, caplog):
    """The regression this file is least able to notice on its own.

    Several rounds of work went into keeping harvested credentials and
    attacker payloads out of stored events. A log line is the obvious place
    for them to come back -- a rejected record logged with its body, a
    connection logged with its first bytes -- and nothing else in this suite
    looks at log output at all.

    Four shapes are sent down one connection: a credential inside a valid
    payload, a credential inside a line that fails to parse, a credential as
    the message kind itself (so it lands in a ProtocolError's text), and a
    credential in a line too long to be a line at all.
    """
    _at_debug(caplog)
    sock = socket.create_connection(("127.0.0.1", receiver.port), timeout=2)
    try:
        sock.sendall(protocol.encode(ips_detection_message(
            rule=RULE, src_ip="198.51.100.9", dst_port=80,
            payload=f"POST /login user=root&password={SECRET}",
            time_ms=1_780_000_000_000)))
        sock.sendall(b'{"kind":"ips_detection", "password":"' +
                     SECRET.encode() + b'"\n')
        sock.sendall(b'{"kind":"' + SECRET.encode() + b'"}\n')
        sock.sendall(b'{"pw":"' + SECRET.encode() + b'"' +
                     b"x" * (protocol.MAX_LINE_BYTES * 2 + 10))
        assert receiver.wait_for(1)
        time.sleep(0.5)
    finally:
        sock.close()

    assert caplog.records, "nothing was logged at all; this test would pass vacuously"
    for record in caplog.records:
        assert SECRET not in record.getMessage(), (
            f"credential leaked into a log line: {record.getMessage()!r}")
        # The formatted form too: a credential passed as a %s argument is
        # absent from the template and present in the output.
        assert SECRET not in str(record.args or "")


def test_the_receiver_prints_nothing_to_stdout(receiver, capsys, caplog):
    """Diagnostics belong in the log. The CLI owns stdout."""
    _at_debug(caplog)
    sock = socket.create_connection(("127.0.0.1", receiver.port), timeout=2)
    try:
        sock.sendall(b"{not json}\n")
        sock.sendall(protocol.encode(ips_detection_message(
            rule=RULE, src_ip="1.2.3.4", dst_port=80,
            time_ms=1_780_000_000_001)))
        assert receiver.wait_for(1)
    finally:
        sock.close()

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    assert any("rejected a malformed line" in r.getMessage()
               for r in caplog.records)


def test_listen_keeps_its_progress_counters_on_stdout(tmp_path, monkeypatch, capsys):
    """The other direction of the same rule.

    An operator ran `soc-ingest listen` to watch these numbers. Routing them
    through `logging` would hide them behind SOC_LOG_LEVEL and wrap a
    progress line in a timestamp and a logger name.
    """
    import threading as _threading
    import time as _time

    from soc_core.ingest import cli as ingest_cli

    stop = _threading.Event()
    real_sleep = _time.sleep

    def fake_sleep(_seconds):
        if stop.is_set():
            raise KeyboardInterrupt
        real_sleep(0.01)

    monkeypatch.setattr(ingest_cli.time, "sleep", fake_sleep)
    result: dict[str, int] = {}

    def run():
        result["code"] = ingest_cli.main(
            ["--db", str(tmp_path / "listen.db"), "listen", "--port", "0",
             "--interval", "0.05"])

    thread = _threading.Thread(target=run, daemon=True)
    thread.start()
    real_sleep(0.6)
    stop.set()
    thread.join(timeout=10)

    out = capsys.readouterr().out
    assert "listening on" in out
    assert "stopped:" in out
    assert result.get("code") == 0


# ---------------------------------------------------------------------------
# `tail`: the same split, in the other long-running command
# ---------------------------------------------------------------------------

ACCESS_LINE = (
    '198.51.100.23 - - [03/Jul/2026:12:00:03 +0000] '
    '"GET /rest/products/search?q=1\' or 1=1-- HTTP/1.1" 500 244 "-" '
    '"sqlmap/1.7.2#stable"'
)


def test_tail_logs_a_rotation_and_keeps_the_event_stream_on_stdout(
        tmp_path, monkeypatch, capsys, caplog):
    """A rotation is a gap in collection and nothing downstream shows it.

    Lines written to the old file between the last poll and the rename are
    never read; the only trace available is this log line. It is a diagnostic
    about the tail process, so it must not appear in the operator's
    `--verbose` event stream, which is what stdout is for here.
    """
    log_path = tmp_path / "access.log"
    log_path.write_text(ACCESS_LINE + "\n", encoding="utf-8")

    from soc_core.ingest import cli as ingest_cli

    # caplog's handler is attached to the package logger rather than root,
    # because cmd_tail calls configure(), which sets propagate = False -- the
    # property test_logging.py asserts. Attaching here is how a host
    # application would consume these records too.
    package_logger = logging.getLogger("soc_core")
    package_logger.addHandler(caplog.handler)
    caplog.set_level(logging.DEBUG)

    calls = {"n": 0}

    def fake_sleep(_seconds):
        calls["n"] += 1
        if calls["n"] == 2:
            # Rotation: the file is replaced by a shorter one.
            log_path.write_text("", encoding="utf-8")
        if calls["n"] >= 5:
            raise KeyboardInterrupt

    monkeypatch.setattr(ingest_cli.time, "sleep", fake_sleep)
    try:
        code = ingest_cli.main([
            "--db", str(tmp_path / "tail.db"), "tail",
            "--source", "labctl", "--path", str(log_path),
            "--from-start", "--verbose", "--poll", "0.01"])
    finally:
        package_logger.removeHandler(caplog.handler)

    assert code == 0
    rotations = [r for r in caplog.records
                 if "rotated or truncated" in r.getMessage()]
    assert rotations, "a rotation produced no log record"
    assert rotations[0].levelno == logging.INFO

    out = capsys.readouterr().out
    assert "tailing" in out, "the operator's banner must stay on stdout"
    assert "HTTP Activity" in out, "--verbose events must stay on stdout"
    assert "rotated or truncated" not in out, (
        "a diagnostic reached the operator's event stream")


def test_the_client_logs_a_reconnect_and_prints_nothing(tmp_path, caplog, capsys):
    """A sensor reconnecting is the fact behind "events stopped at 03:40".

    It is also the only place the sensor side has to say anything at all: the
    client runs on the IPS packet path, where a log line per message would
    cost more than the inspection it interrupts. Connects are logged at INFO
    because they are rare; failures to connect at DEBUG because they are not.
    """
    caplog.set_level(logging.DEBUG, logger="soc_core.ingest.protocol")

    with IngestClient("ips", host="127.0.0.1", port=1) as client:
        assert client.send(ips_detection_message(
            rule=RULE, src_ip="1.2.3.4", dst_port=80)) is False
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING], (
        "a collector that is merely absent must not produce warnings on the "
        "packet path")
    assert any("cannot reach collector" in r.getMessage()
               for r in caplog.records)

    caplog.clear()
    with IngestReceiver(str(tmp_path / "client.db"), port=0) as rx:
        with IngestClient("ips", host="127.0.0.1", port=rx.port) as client:
            assert client.send(ips_detection_message(
                rule=RULE, src_ip="1.2.3.4", dst_port=80,
                time_ms=1_780_000_000_002)) is True
            assert rx.wait_for(1)

    connects = [r for r in caplog.records
                if "connected to collector" in r.getMessage()]
    assert len(connects) == 1
    assert connects[0].levelno == logging.INFO
    assert capsys.readouterr().out == ""
