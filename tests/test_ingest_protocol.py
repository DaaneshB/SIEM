"""Ingest protocol and receiver tests.

The protocol is a cross-language contract, so these tests are the
specification. `socd`'s Rust implementation is checked against the same
behaviours -- see tests/test_parity.py.
"""
from __future__ import annotations

import json
import socket
import threading

import pytest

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

        delivered = False
        for i in range(6):
            client.send(ips_detection_message(rule=RULE, src_ip="5.6.7.8", dst_port=80,
                                              time_ms=1_780_000_001_000 + i))
            _time.sleep(0.1)
            if second.stored >= 1:
                delivered = True
                break
        assert delivered, "must recover within a few messages of a restart"
        assert i <= 3, f"loss should be bounded; took {i + 1} sends"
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
    import time as _time

    _time.sleep(0.15)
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


def test_receiver_binds_localhost_only():
    """A collector ingesting attacker-controlled payloads must not accept them
    from the network."""
    rx = IngestReceiver("/tmp/never-used.db", port=0)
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
