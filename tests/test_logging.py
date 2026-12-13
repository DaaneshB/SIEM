"""Tests for the daemons' logging setup.

Format and level are asserted against a real handler writing to a real
stream, not against caplog: caplog attaches to the root logger, and the one
property most worth pinning here is that `configure()` never puts anything on
the root logger. A test that depended on root handlers could not tell a
working setup from a hijacked one.
"""
from __future__ import annotations

import io
import json
import logging

import pytest

import soc_core.logging as soc_logging


@pytest.fixture(autouse=True)
def _clean_logging():
    """Undo `configure()` after every test in this file.

    `configure()` sets `propagate = False` on the package loggers, which is
    the whole point of it, and would otherwise silence caplog in every test
    module that runs after this one.
    """
    soc_logging.reset()
    yield
    soc_logging.reset()


@pytest.fixture
def stream():
    return io.StringIO()


def _lines(stream: io.StringIO) -> list[str]:
    return [line for line in stream.getvalue().splitlines() if line]


# --------------------------------------------------------------------------
# level
# --------------------------------------------------------------------------

def test_level_comes_from_the_environment(monkeypatch, stream):
    monkeypatch.setenv(soc_logging.ENV_LEVEL, "WARNING")
    soc_logging.configure(stream=stream)

    log = logging.getLogger("soc_core.test")
    log.info("not this one")
    log.warning("this one")

    lines = _lines(stream)
    assert len(lines) == 1
    assert "this one" in lines[0]
    assert "not this one" not in lines[0]


def test_debug_level_lets_debug_through(monkeypatch, stream):
    monkeypatch.setenv(soc_logging.ENV_LEVEL, "DEBUG")
    soc_logging.configure(stream=stream)
    logging.getLogger("soc_core.test").debug("visible")
    assert any("visible" in line for line in _lines(stream))


def test_an_unreadable_level_falls_back_rather_than_silencing(monkeypatch, stream):
    """A typo in a unit file must not turn the logs off."""
    monkeypatch.setenv(soc_logging.ENV_LEVEL, "VERBOSE-ISH")
    soc_logging.configure(stream=stream)
    logging.getLogger("soc_core.test").info("still logging")
    assert any("still logging" in line for line in _lines(stream))


# --------------------------------------------------------------------------
# format
# --------------------------------------------------------------------------

def test_text_format_carries_time_level_logger_and_message(monkeypatch, stream):
    monkeypatch.setenv(soc_logging.ENV_FORMAT, "text")
    soc_logging.configure(stream=stream)
    logging.getLogger("soc_core.ingest.receiver").warning("rejected a line")

    line = _lines(stream)[0]
    assert "WARNING" in line
    assert "soc_core.ingest.receiver" in line
    assert "rejected a line" in line
    # A timestamp, not just any digits: the year, at the front.
    assert line[:2] == "20"


def test_json_format_is_one_ingestible_object_per_line(monkeypatch, stream):
    """This is a SIEM; its own collector log should be machine-readable."""
    monkeypatch.setenv(soc_logging.ENV_FORMAT, "json")
    soc_logging.configure(stream=stream)
    log = logging.getLogger("soc_core.ingest.receiver")
    log.warning("refused connection")
    log.info("accepted connection")

    lines = _lines(stream)
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert first["level"] == "WARNING"
    assert first["logger"] == "soc_core.ingest.receiver"
    assert first["message"] == "refused connection"
    assert first["ts"].startswith("20") and first["ts"].endswith("Z")


def test_json_carries_the_correlation_id_as_a_field(monkeypatch, stream):
    monkeypatch.setenv(soc_logging.ENV_FORMAT, "json")
    soc_logging.configure(stream=stream)
    log = soc_logging.bind(logging.getLogger("soc_core.ingest.receiver"), "deadbeef")
    log.warning("dropped client")

    record = json.loads(_lines(stream)[0])
    assert record[soc_logging.CORRELATION_FIELD] == "deadbeef"


def test_an_unknown_format_falls_back_to_text(monkeypatch, stream):
    monkeypatch.setenv(soc_logging.ENV_FORMAT, "yaml")
    soc_logging.configure(stream=stream)
    logging.getLogger("soc_core.test").warning("hello")
    assert any("hello" in line for line in _lines(stream))
    with pytest.raises(json.JSONDecodeError):
        json.loads(_lines(stream)[-1])


def test_correlation_ids_differ(monkeypatch):
    ids = {soc_logging.new_correlation_id() for _ in range(50)}
    assert len(ids) == 50
    assert all(len(i) == 8 for i in ids)


# --------------------------------------------------------------------------
# the two properties that make this safe to call from a library import path
# --------------------------------------------------------------------------

def test_configure_adds_nothing_to_the_root_logger(stream):
    """A host application that imports soc_core keeps its own logging.

    Installing a handler on root -- the thing `basicConfig()` does -- would
    reformat and re-level every log line of whatever imported us.
    """
    root = logging.getLogger()
    before = list(root.handlers)
    before_level = root.level

    soc_logging.configure(stream=stream)

    assert list(root.handlers) == before
    assert root.level == before_level
    for name in soc_logging.PACKAGE_LOGGERS:
        assert logging.getLogger(name).handlers


def test_configure_is_idempotent(stream):
    """Called from every entry point and every test; must not stack handlers."""
    soc_logging.configure(level="INFO", fmt="text", stream=stream)
    soc_logging.configure(level="INFO", fmt="text", stream=stream)
    soc_logging.configure(level="INFO", fmt="text", stream=stream)

    handlers = [h for h in logging.getLogger("soc_core").handlers
                if h.get_name() == "soc-core"]
    assert len(handlers) == 1

    logging.getLogger("soc_core.test").info("once")
    assert len(_lines(stream)) == 1


def test_reconfiguring_replaces_our_handler_and_keeps_others(stream):
    other = logging.StreamHandler(io.StringIO())
    other.set_name("someone-elses")
    logging.getLogger("soc_core").addHandler(other)
    try:
        soc_logging.configure(level="INFO", fmt="text", stream=stream)
        soc_logging.configure(level="DEBUG", fmt="json", stream=stream)
        names = [h.get_name() for h in logging.getLogger("soc_core").handlers]
        assert names.count("soc-core") == 1
        assert "someone-elses" in names
    finally:
        logging.getLogger("soc_core").removeHandler(other)


def test_the_honeypot_package_is_configured_too(stream):
    soc_logging.configure(level="INFO", fmt="text", stream=stream)
    logging.getLogger("honeypot.service").info("listener up")
    assert any("listener up" in line for line in _lines(stream))


# --------------------------------------------------------------------------
# safe_summary -- the allowlist that keeps payloads out of log lines
# --------------------------------------------------------------------------

def test_safe_summary_keeps_only_allowlisted_fields():
    message = {
        "kind": "ips_detection",
        "src_ip": "198.51.100.9",
        "dst_port": 80,
        "payload": "POST /login username=root&password=hunter2",
        "credentials": [["root", "hunter2"]],
        "raw": "root:hunter2",
        "detail": {"authorization": "Basic cm9vdDpodW50ZXIy"},
    }
    summary = soc_logging.safe_summary(message)

    assert summary == {"kind": "ips_detection", "src_ip": "198.51.100.9",
                       "dst_port": 80}
    assert "hunter2" not in json.dumps(summary)
    assert "cm9vdDpodW50ZXIy" not in json.dumps(summary)


def test_safe_summary_excludes_a_field_nobody_allowlisted():
    """An allowlist, so a field added next year is out until it is added here."""
    summary = soc_logging.safe_summary(
        {"kind": "hello", "session_token": "s3cr3t-token"})
    assert summary == {"kind": "hello"}


def test_safe_summary_accepts_an_observation_object():
    from honeypot.record import Observation

    observation = Observation(service="telnet", src_ip="203.0.113.7",
                              src_port=4444, dst_port=23, time_ms=1)
    observation.credentials = [["admin", "SuperSecret1"]]
    observation.payload = "admin\r\nSuperSecret1\r\n"

    summary = soc_logging.safe_summary(observation)
    assert summary["service"] == "telnet"
    assert summary["src_ip"] == "203.0.113.7"
    assert "SuperSecret1" not in json.dumps(summary)


def test_safe_kv_renders_the_same_allowlist_as_pairs():
    pairs = soc_logging.safe_kv({
        "kind": "ips_detection",
        "src_ip": "198.51.100.9",
        "payload": f"password={'hunter2'}",
    })
    assert pairs == "kind=ips_detection src_ip=198.51.100.9"
    assert "hunter2" not in pairs
