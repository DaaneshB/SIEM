"""labctl must run identically with no soc_core installed.

The core CLI is deliberately pyyaml-only. This hook is additive and optional,
and these tests are what keep that true.
"""
from __future__ import annotations

import subprocess
import sys

import pytest

from labctl import siem, telemetry


@pytest.fixture(autouse=True)
def _clean_hook():
    siem.reset()
    yield
    siem.reset()


def test_env_var_disables_the_hook(monkeypatch):
    monkeypatch.setenv("LABCTL_SIEM_EMIT", "0")
    siem.reset()
    assert siem.enabled() is False


def test_emit_failure_is_swallowed_and_warned_once(monkeypatch, capsys):
    def boom(**kwargs):
        raise RuntimeError("database is locked")

    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", boom)
    monkeypatch.setattr(siem, "_checked", True)
    for _ in range(4):
        siem.emit_request({"src_ip": "192.0.2.1", "method": "GET", "path": "/"})
    assert capsys.readouterr().out.count("[siem]") == 1


def test_hook_passes_the_log_timestamp_not_wall_clock(monkeypatch):
    """soc_core derives event identity partly from time, so replaying a
    rotated log must reproduce the same ids and stay idempotent."""
    captured = {}
    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", lambda **kw: captured.update(kw))
    monkeypatch.setattr(siem, "_checked", True)

    line = ('198.51.100.23 - - [03/Jul/2026:12:00:05 +0000] '
            '"GET /s?q=1 union select 1 HTTP/1.1" 500 244 "-" "sqlmap/1.7"')
    event = telemetry.annotate(telemetry.parse_line(line, target="juice-shop"))
    siem.emit_request(event, target="juice-shop")

    assert captured["time_ms"] == int(event["epoch"] * 1000)
    assert captured["attack_label"] == telemetry.classify(
        telemetry.parse_line(line, target="juice-shop")
    )
    assert captured["target"] == "juice-shop"


def test_annotate_does_not_emit(monkeypatch):
    """annotate() is on the dashboard's per-request read path. Emitting there
    would re-send the whole log on every page refresh."""
    calls = []
    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", lambda **kw: calls.append(kw))
    monkeypatch.setattr(siem, "_checked", True)

    line = '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"'
    for _ in range(3):
        telemetry.annotate(telemetry.parse_line(line))
    assert calls == []


def test_follow_emits_exactly_once_per_line(monkeypatch, tmp_path):
    calls = []
    siem.reset()
    monkeypatch.setattr(siem, "_emit_fn", lambda **kw: calls.append(kw))
    monkeypatch.setattr(siem, "_checked", True)

    log = tmp_path / "access.log"
    log.write_text(
        '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "-"\n'
        '192.0.2.2 - - [03/Jul/2026:12:00:01 +0000] "GET /b HTTP/1.1" 200 1 "-" "-"\n'
    )
    gen = telemetry.follow(str(log), target="t", from_start=True, poll_interval=0.01)
    next(gen)
    next(gen)
    gen.close()
    assert len(calls) == 2
    assert [c["path"] for c in calls] == ["/a", "/b"]


def test_telemetry_imports_without_soc_core():
    code = (
        "from labctl import telemetry, siem;"
        "assert siem.enabled() is False;"
        "e = telemetry.parse_line('192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "
        "\\\"GET /x HTTP/1.1\\\" 200 1 \\\"-\\\" \\\"-\\\"');"
        "assert e['path'] == '/x';"
        "print('OK')"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True, text=True,
        env={"PATH": "/usr/bin:/bin", "LABCTL_SIEM_EMIT": "0"},
    )
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


# --------------------------------------------------------------------------
# socket transport (Week 4)
# --------------------------------------------------------------------------

def test_socket_is_preferred_and_carries_the_target(monkeypatch):
    import json
    import socket as sk
    import threading

    server = sk.socket(sk.AF_INET, sk.SOCK_STREAM)
    server.setsockopt(sk.SOL_SOCKET, sk.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    received: list[dict] = []

    def serve():
        conn, _ = server.accept()
        buf = b""
        try:
            conn.settimeout(2.0)
            while len(received) < 2:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        received.append(json.loads(line))
        except Exception:
            pass
        finally:
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    monkeypatch.delenv("LABCTL_SIEM_EMIT", raising=False)
    monkeypatch.setenv("SOC_INGEST_PORT", str(port))
    siem.reset()
    try:
        assert siem.transport() == "socket"
        line = ('198.51.100.23 - - [03/Jul/2026:12:00:05 +0000] '
                '"GET /s?q=1 union select 1 HTTP/1.1" 500 244 "-" "sqlmap/1.7"')
        event = telemetry.annotate(telemetry.parse_line(line, target="juice-shop"))
        siem.emit_request(event, target_name="juice-shop")
        thread.join(timeout=2)
    finally:
        siem.reset()
        server.close()

    assert received[0]["sensor"] == "labctl"
    activity = received[1]
    assert activity["kind"] == "http_activity"
    assert activity["target"] == "juice-shop"
    assert activity["attack_label"] is not None
    assert activity["time_ms"] == int(event["epoch"] * 1000)


def test_legacy_target_keyword_still_works(monkeypatch):
    """telemetry.follow() calls emit_request(event, target=...). Renaming the
    parameter without keeping the old name would break the live path silently."""
    captured: list[dict] = []
    monkeypatch.delenv("LABCTL_SIEM_EMIT", raising=False)
    siem.reset()

    class FakeClient:
        def send(self, message):
            captured.append(message)
            return True

        def close(self):
            pass

    monkeypatch.setattr(siem, "_client", FakeClient())
    monkeypatch.setattr(siem, "_checked", True)
    siem.emit_request({"src_ip": "1.2.3.4", "method": "GET", "path": "/",
                       "epoch": 1_780_000_000.0}, target="juice-shop")
    assert captured[0]["target"] == "juice-shop"
    siem.reset()
