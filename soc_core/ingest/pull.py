"""Fetch honeypot observations over SSH. The home side initiates, always.

The direction is the design. A box built to be attacked must not hold a
credential that reaches anything of yours, and must not be able to open a
connection inward. So the SIEM reaches out, reads, and disconnects; the
honeypot knows nothing about home.

That rules out the tidier-looking options. A push over a tunnel would mean
the honeypot holding a key to your network. Running the collector on the VPS
would mean the SIEM sitting on the box you are inviting attackers onto.
Pulling is slower and less elegant and it is the one that fails safe.

State is a byte offset per host, kept locally. Re-running fetches only what
is new, and a rotated or truncated remote log is detected by size rather than
assumed -- the usual way a tail silently stops producing output.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from dataclasses import dataclass
from typing import Iterable, Optional

DEFAULT_STATE_PATH = os.environ.get(
    "SOC_PULL_STATE", os.path.expanduser("~/.soc-pull-state.json"))

#: Give up on a remote that is not answering. A honeypot under heavy load,
#: or being rebuilt, must not hang the collector indefinitely.
SSH_TIMEOUT_SECONDS = 60

#: Bytes fetched in one run. A honeypot that has been collecting for a month
#: while nobody looked should not try to stream the whole log into memory.
MAX_FETCH_BYTES = 32 * 1024 * 1024


@dataclass
class PullResult:
    host: str
    fetched_bytes: int
    lines: int
    rotated: bool
    offset: int
    error: Optional[str] = None


class PullState:
    """Byte offset per (host, path), on local disk."""

    def __init__(self, path: str = DEFAULT_STATE_PATH) -> None:
        self.path = path
        self._data: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                self._data = json.load(handle)
        except (OSError, ValueError):
            self._data = {}

    def save(self) -> None:
        directory = os.path.dirname(os.path.abspath(self.path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(self._data, handle, indent=2, sort_keys=True)
        os.replace(tmp, self.path)

    @staticmethod
    def _key(host: str, path: str) -> str:
        return f"{host}:{path}"

    def offset(self, host: str, path: str) -> int:
        return int(self._data.get(self._key(host, path), {}).get("offset", 0))

    def record(self, host: str, path: str, offset: int) -> None:
        self._data[self._key(host, path)] = {"offset": offset}


def _ssh(host: str, command: str, identity: Optional[str] = None,
         port: int = 22, runner=subprocess.run) -> subprocess.CompletedProcess:
    argv = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"ConnectTimeout={SSH_TIMEOUT_SECONDS}",
        "-p", str(port),
    ]
    if identity:
        argv += ["-i", identity]
    argv += [host, command]
    return runner(argv, capture_output=True, timeout=SSH_TIMEOUT_SECONDS + 30)


def remote_size(host: str, path: str, **kw) -> Optional[int]:
    """Size of the remote log, or None if it cannot be read."""
    quoted = shlex.quote(path)
    result = _ssh(host, f"wc -c < {quoted}", **kw)
    if result.returncode != 0:
        return None
    try:
        return int((result.stdout or b"").decode("utf-8", "replace").strip())
    except ValueError:
        return None


def fetch(host: str, path: str, state: PullState, **kw) -> PullResult:
    """Fetch new bytes since the last run.

    Rotation is detected rather than assumed: if the remote file is now
    smaller than our offset, it was rotated or truncated and we start again
    from zero. Without that check a rotated log means the collector reads
    past the end forever and quietly collects nothing.
    """
    size = remote_size(host, path, **kw)
    if size is None:
        return PullResult(host, 0, 0, False, state.offset(host, path),
                          error=f"cannot read {path} on {host}")

    offset = state.offset(host, path)
    rotated = size < offset
    if rotated:
        offset = 0
    if size == offset:
        return PullResult(host, 0, 0, rotated, offset)

    if size - offset > MAX_FETCH_BYTES:
        # Take the most recent window rather than everything. Skipping is
        # visible in the result; silently streaming 2 GB is not.
        offset = size - MAX_FETCH_BYTES

    quoted = shlex.quote(path)
    result = _ssh(host, f"tail -c +{offset + 1} {quoted}", **kw)
    if result.returncode != 0:
        detail = (result.stderr or b"").decode("utf-8", "replace").strip()
        return PullResult(host, 0, 0, rotated, offset, error=detail or "ssh failed")

    data = result.stdout or b""
    text = data.decode("utf-8", errors="replace")
    # Only whole lines. A partial final line is left for the next run, so a
    # record is never split across two fetches and mangled.
    consumed = text.rfind("\n") + 1
    whole = text[:consumed]
    lines = [line for line in whole.splitlines() if line.strip()]
    state.record(host, path, offset + len(whole.encode("utf-8")))
    fetch.last_lines = lines  # type: ignore[attr-defined]
    return PullResult(host, len(data), len(lines), rotated,
                      offset + len(whole.encode("utf-8")))


def fetch_lines(host: str, path: str, state: PullState, **kw):
    """`fetch`, returning (result, lines)."""
    result = fetch(host, path, state, **kw)
    lines = getattr(fetch, "last_lines", [])
    fetch.last_lines = []  # type: ignore[attr-defined]
    return result, lines
