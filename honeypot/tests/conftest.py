"""What the honeypot's tests share: a caller, and the records it left.

No test in this folder contains a real attack, and only this file opens
connections: an antivirus takes a script that does both for the malware it
resembles and removes it. What the rules make of real attacks is tested in
tests/test_honeypot_pipeline.py.
"""
from __future__ import annotations

import json
import socket
import time

import pytest

from honeypot.service import Honeypot


class Caller:
    """One client of one listener on this machine."""

    def __init__(self, port: int, timeout: float = 5) -> None:
        self._sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)

    def send(self, data: bytes) -> None:
        self._sock.sendall(data)

    def wait_for(self, text: bytes) -> None:
        """Read up to `text`. One recv() can return two messages or half of one."""
        seen = b""
        while text not in seen:
            chunk = self._sock.recv(4096)
            assert chunk, f"closed before {text!r}; got {seen!r}"
            seen += chunk

    def hang_up(self) -> None:
        self._sock.close()


@pytest.fixture
def honeypot(tmp_path):
    hp = Honeypot(str(tmp_path / "honeypot.ndjson"), host="127.0.0.1")
    yield hp
    hp.stop()


def records(hp: Honeypot, expected: int, timeout: float = 12) -> list[dict]:
    """Every record, once there are `expected` of them."""
    deadline = time.monotonic() + timeout
    while hp.log.written < expected and time.monotonic() < deadline:
        time.sleep(0.05)
    assert hp.log.written >= expected, f"{hp.log.written} of {expected} records written"
    with open(hp.log.path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]
