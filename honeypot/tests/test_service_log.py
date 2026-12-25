"""What the service says about itself.

The listeners run under systemd with no terminal: anything they have to say
goes to `logging`. `python -m honeypot` still prints its banner, its port
list and its status line, because someone typed it and is reading them.
"""
from __future__ import annotations

import logging
import socket
import time

from honeypot import protocols
from honeypot.tests.conftest import Caller, records

#: Distinctive enough that a substring search for it cannot match by
#: accident.
SECRET = "a-password-that-is-nowhere-else"


def test_harvested_credentials_never_reach_the_log(honeypot, caplog):
    """The regression nothing else here would catch.

    Every byte this process reads is attacker-chosen, and the record format
    went through several rounds of bounding and review before it was allowed
    to store any of it. A log line is where that work gets undone -- a
    handler error logged with the bytes it choked on, a connection logged
    with its first packet. DEBUG, because a leak that needs
    SOC_LOG_LEVEL=DEBUG to appear is still a leak and DEBUG is exactly what
    someone turns on while chasing a problem.
    """
    caplog.set_level(logging.DEBUG, logger="honeypot")
    caller = Caller(honeypot.add(0, "telnet").start())
    caller.send(b"alice\r\n" + SECRET.encode() + b"\r\n")
    caller.wait_for(protocols.telnet.FAILURE)
    caller.hang_up()

    # It was captured: the test is about where it is *not*.
    assert records(honeypot, 1)[0]["credentials"][0] == ["alice", SECRET]

    assert caplog.records, "nothing was logged; this test would pass vacuously"
    for record in caplog.records:
        assert SECRET not in record.getMessage(), (
            f"credential leaked into a log line: {record.getMessage()!r}")
        assert SECRET not in str(record.args or "")


def test_a_handler_error_is_logged_without_what_it_choked_on(honeypot, monkeypatch,
                                                             caplog):
    """A handler's exception text is as much the client's choice as the payload."""
    caplog.set_level(logging.DEBUG, logger="honeypot")

    def failing(sock, observation, read):
        read()
        raise ValueError(f"cannot parse {SECRET}")

    monkeypatch.setitem(protocols.HANDLERS, "http", failing)
    caller = Caller(honeypot.add(0, "http").start())
    caller.send(b"GET /?pw=" + SECRET.encode() + b" HTTP/1.1\r\n\r\n")
    records(honeypot, 1)
    caller.hang_up()

    errors = [r for r in caplog.records if "handler raised" in r.getMessage()]
    assert errors, "a raising handler produced no log record"
    assert errors[0].levelno == logging.WARNING
    assert "ValueError" in errors[0].getMessage()
    assert SECRET not in caplog.text


def test_a_port_that_cannot_bind_is_logged_not_printed(honeypot, capsys, caplog):
    """Under systemd nobody is reading stdout.

    `Honeypot.start()` used to print this, which meant the one message
    explaining why a listener is missing went to a stream with no reader.
    """
    caplog.set_level(logging.DEBUG, logger="honeypot")
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    taken = blocker.getsockname()[1]
    try:
        honeypot.add(taken, "ssh")
        started = honeypot.start()
    finally:
        blocker.close()

    assert started == []
    captured = capsys.readouterr()
    assert captured.out == "", "a service diagnostic reached stdout"
    failures = [r for r in caplog.records if "could not bind" in r.getMessage()]
    assert failures, "a port that could not bind produced no log record"
    assert failures[0].levelno == logging.ERROR
    assert str(taken) in failures[0].getMessage()


def test_an_observation_that_cannot_be_written_is_logged_and_counted(honeypot,
                                                                     caplog,
                                                                     monkeypatch):
    """A full disk must not look like an idle internet.

    `write()` used to raise, from a daemon thread, where the exception
    reached `threading.excepthook` and nothing else -- while `recorded` was
    incremented regardless, so the status line kept climbing. The log line
    and the `lost` counter are both here to make that state visible.
    """
    caplog.set_level(logging.DEBUG, logger="honeypot")
    port = honeypot.add(0, "ssh").start()
    listener = honeypot.listeners[0]

    # The module's `open`, not `write` itself: the point of the test is that
    # the failure is caught where it actually happens, inside write().
    def boom(*_args, **_kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("honeypot.record.open", boom, raising=False)

    caller = Caller(port)
    caller.wait_for(b"SSH-2.0-")
    caller.hang_up()
    deadline = time.time() + 8
    while time.time() < deadline and listener.lost == 0:
        time.sleep(0.1)

    assert listener.lost == 1
    assert listener.recorded == 0, "an unwritten observation was counted as recorded"
    assert honeypot.log.failed == 1
    failures = [r for r in caplog.records
                if "could not append" in r.getMessage()]
    assert failures, "a failed write produced no log record"
    assert failures[0].levelno == logging.ERROR
    assert "No space left on device" in failures[0].getMessage()
    lost = [r for r in caplog.records if "it is lost" in r.getMessage()]
    assert lost and lost[0].levelno == logging.ERROR
