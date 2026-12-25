"""The honeypot sits on a public IP, and these tests are about abuse.

Every byte the service reads is chosen by a stranger, so the failure worth
testing for is not compromise but exhaustion: a honeypot that can be made to
stop recording, or to fill its own disk, has failed even though nothing was
breached.

RFC 5737 documentation addresses and loopback only.
"""
from __future__ import annotations

import json
import time

from honeypot.record import MAX_CREDENTIALS, MAX_PAYLOAD_BYTES, Observation, ObservationLog
from honeypot.tests.conftest import Caller, records


def test_a_long_request_is_counted_honestly_and_not_stored(honeypot):
    """The record must not under-report what arrived.

    A client that streamed 4.9 MB once produced `bytes_received: 2048,
    truncated: false`, because the handler read one buffer and returned and
    nothing looked at what kept coming. An analyst reading that would
    conclude a scanner sent a small request.
    """
    caller = Caller(honeypot.add(0, "http").start(), timeout=10)
    try:
        caller.send(b"A" * 3_000_000)
    except OSError:
        pass
    time.sleep(0.3)
    caller.hang_up()

    [record] = records(honeypot, 1)
    assert record["bytes_captured"] <= MAX_PAYLOAD_BYTES
    assert record["bytes_received"] > 10 * MAX_PAYLOAD_BYTES, (
        "what actually arrived must be reported, not just what was kept")
    assert record["truncated"] is True
    assert len(record["payload"]) <= MAX_PAYLOAD_BYTES


def test_truncated_is_false_when_the_payload_is_complete(honeypot):
    """The flag has to be useful in both directions, or it means nothing.
    An earlier definition flagged a connection that dropped six trailing
    bytes; the one before that left a 4.9 MB request reading false."""
    caller = Caller(honeypot.add(0, "http").start())
    caller.send(b"GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n")
    time.sleep(0.3)
    caller.hang_up()

    [record] = records(honeypot, 1)
    assert record["truncated"] is False
    assert record["bytes_received"] == record["bytes_captured"]


def test_concurrent_connections_are_capped(honeypot):
    """Thousands of connections must cost a bounded amount. Refused ones are
    still counted: their number is itself the observation."""
    listener = honeypot.add(0, "http")
    listener.max_concurrent = 4
    port = listener.start()
    callers = [Caller(port) for _ in range(12)]
    time.sleep(0.5)
    assert (listener.accepted, listener.refused) == (12, 8)
    for caller in callers:
        caller.hang_up()


def test_one_source_cannot_take_every_slot(honeypot):
    listener = honeypot.add(0, "telnet")
    listener.max_per_source = 2
    port = listener.start()
    callers = [Caller(port) for _ in range(5)]
    time.sleep(0.5)
    assert listener.refused == 3
    assert listener._per_source.get("127.0.0.1") == 2
    for caller in callers:
        caller.hang_up()
    deadline = time.monotonic() + 5
    while listener._per_source and time.monotonic() < deadline:
        time.sleep(0.1)
    assert listener._per_source == {}, "slots are given back"


def test_a_slow_client_cannot_hold_a_slot_past_the_deadline(honeypot, monkeypatch):
    """The timeout was per recv, so a byte every 0.8s under a 1s timeout
    stayed connected indefinitely."""
    monkeypatch.setattr("honeypot.service.CONNECTION_TIMEOUT_SECONDS", 1.0)
    caller = Caller(honeypot.add(0, "telnet").start())
    try:
        for _ in range(8):
            caller.send(b"a")
            time.sleep(0.4)
    except OSError:
        pass
    caller.hang_up()
    [record] = records(honeypot, 1)
    assert record["duration_ms"] < 2500, record["duration_ms"]


def test_a_handler_that_raises_does_not_kill_the_listener(honeypot, monkeypatch):
    """Everything a handler touches is chosen by the client. One of them
    raising must cost that connection and nothing else."""
    from honeypot import protocols

    calls = {"n": 0}

    def failing(sock, observation, read):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("malformed input")
        observation.detail["phase"] = "ok"

    monkeypatch.setitem(protocols.HANDLERS, "http", failing)
    port = honeypot.add(0, "http").start()

    Caller(port).hang_up()
    first = records(honeypot, 1)
    Caller(port).hang_up()
    assert first[0]["detail"]["handler_error"] == "RuntimeError"
    assert records(honeypot, 2)[1]["detail"]["phase"] == "ok"


def test_the_record_is_bounded_whatever_is_put_in_it():
    """Serialisation is the last line: even a record built with absurd
    values must not produce an unbounded line on disk."""
    observation = Observation(
        service="http", src_ip="203.0.113.9", src_port=1, dst_port=80,
        time_ms=0,
        payload="A" * 500_000,
        payload_hex="ff" * 500_000,
        credentials=[["u", "p"]] * 5_000,
        detail={f"k{i}": "v" * 5_000 for i in range(500)},
    )
    line = observation.to_json()
    assert len(line) < 32_000, f"record serialised to {len(line)} bytes"
    assert len(json.loads(line)["credentials"]) == MAX_CREDENTIALS


def test_a_record_leads_with_its_time_and_source():
    """The pull fingerprints a log's first 256 bytes; a record that began
    with the payload made the same scanner request on two days look like
    the same file."""
    obs = Observation(service="http", src_ip="192.0.2.9", src_port=4444,
                      dst_port=80, time_ms=1_700_000_000_000,
                      payload="�" * 100, payload_hex="ff" * 100)
    line = obs.to_json()
    assert line.startswith('{"time_ms":1700000000000,"src_ip":"192.0.2.9"')
    assert "\\ufffd" not in line, "written as UTF-8, not six-character escapes"
    assert json.loads(line)["payload"] == "�" * 100


def test_the_log_stops_at_its_size_cap(tmp_path):
    log = ObservationLog(str(tmp_path / "h.ndjson"), max_bytes=500)
    obs = Observation(service="ssh", src_ip="192.0.2.9", src_port=1,
                      dst_port=22, time_ms=1)
    results = [log.write(obs) for _ in range(20)]
    assert results[0] is True
    assert False in results
    assert log.capped > 0
    assert (tmp_path / "h.ndjson").stat().st_size < 500 + 400
