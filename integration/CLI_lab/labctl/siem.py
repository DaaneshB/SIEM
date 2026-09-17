"""Optional SIEM emit hook.

labctl writes nothing of its own -- it reads the target container's access
log. soc-platform can ingest that same file from the outside with no changes
here. This module exists so the *live* path (telemetry.follow) can hand the
SIEM a structured event directly instead of round-tripping through a regex,
which keeps labctl's target attribution and avoids re-parsing.

Two transports, tried in order: a socket to the collector on 127.0.0.1:5140,
then the `soc_core.emit` import hook. The socket is preferred because the
production collector (`socd`) is Rust, and a Python import hook cannot reach
it. Both are optional; neither is a dependency.

Hard rule: labctl must run identically when soc_core is not installed. The
core CLI stays pyyaml-only; this is strictly additive and entirely optional.

Disable explicitly with LABCTL_SIEM_EMIT=0.
"""
from __future__ import annotations

import os
from typing import Any, Optional

_emit_fn = None
_client = None
_checked = False
_warned = False

def _endpoint() -> tuple[str, int]:
    """Collector address, read at resolve time rather than import time.

    Reading it at import froze the value before anything could configure it --
    including the operator, not just the tests.
    """
    return (
        os.environ.get("SOC_INGEST_HOST", "127.0.0.1"),
        int(os.environ.get("SOC_INGEST_PORT", "5140")),
    )


class _SocketClient:
    """Minimal NDJSON client. Deliberately not importing soc_core.

    Duplicating ~30 lines of socket code is the right call here: taking the
    client from soc_core would make the socket path -- the one that exists to
    remove a Python dependency -- depend on Python soc_core being installed.
    """

    def __init__(self, host: str, port: int, timeout: float = 0.25) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self._sock = None

    def connect(self) -> bool:
        import json
        import socket

        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(
                json.dumps({"kind": "hello", "protocol": 1, "sensor": "labctl"}).encode()
                + b"\n"
            )
            self._sock = sock
            return True
        except OSError:
            self._sock = None
            return False

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def send(self, message: dict) -> bool:
        import json

        line = json.dumps(message, separators=(",", ":")).encode() + b"\n"
        for attempt in (1, 2):
            if self._sock is None and not self.connect():
                return False
            try:
                self._sock.sendall(line)
                return True
            except OSError:
                self.close()
                if attempt == 2:
                    return False
        return False


def reset() -> None:
    """Clear the cached lookup. For tests that toggle the environment."""
    global _emit_fn, _client, _checked, _warned
    if _client is not None:
        _client.close()
    _emit_fn, _client, _checked, _warned = None, None, False, False


def enabled() -> bool:
    return _resolve() is not None



def _resolve():
    global _emit_fn, _client, _checked
    if _checked:
        return _emit_fn or _client
    _checked = True

    if os.environ.get("LABCTL_SIEM_EMIT", "1") == "0":
        return None

    try:
        _client = _SocketClient(*_endpoint())
        if _client.connect():
            return _client
        _client = None
    except Exception:  # noqa: BLE001
        _client = None

    try:
        from soc_core.emit import emit_http_activity

        _emit_fn = emit_http_activity
    except ImportError:
        _emit_fn = None
    return _emit_fn


def transport() -> str:
    """Which path is in use: 'socket', 'import', or 'none'."""
    _resolve()
    if _client is not None:
        return "socket"
    if _emit_fn is not None:
        return "import"
    return "none"


def reset() -> None:
    """Clear the cached lookup. For tests that toggle the environment."""
    global _emit_fn, _client, _checked, _warned
    if _client is not None:
        _client.close()
    _emit_fn, _client, _checked, _warned = None, None, False, False


def enabled() -> bool:
    return _resolve() is not None


def emit_request(event: dict[str, Any], target_name: Optional[str] = None,
                 target: Optional[str] = None) -> None:
    """Best-effort structured emit of one parsed+annotated request event.

    `target_name` is the labctl target. The legacy `target=` keyword is still
    accepted so telemetry.follow() -- and anyone who already calls this --
    keeps working unchanged.

    The access log's own timestamp is passed through rather than wall clock.
    soc_core derives event identity from those fields, so re-following a
    rotated or replayed log produces the same ids and the store stays
    idempotent -- ingesting the same request twice must not double a count.
    """
    target_name = target_name or target
    if _resolve() is None:
        return

    epoch = event.get("epoch")
    try:
        if _client is not None:
            _client.send({
                "kind": "http_activity",
                "src_ip": event.get("src_ip"),
                "method": event.get("method"),
                "path": event.get("path"),
                "status_code": event.get("status"),
                "response_size": event.get("size", 0) or 0,
                "user_agent": event.get("user_agent", "") or "",
                "referrer": event.get("referer", "") or "",
                "target": target_name or event.get("target"),
                "attack_label": event.get("attack"),
                "time_ms": int(epoch * 1000) if epoch else None,
            })
            return

        _emit_fn(
            src_ip=event.get("src_ip"),
            method=event.get("method"),
            path=event.get("path"),
            status_code=event.get("status"),
            response_size=event.get("size", 0) or 0,
            user_agent=event.get("user_agent", "") or "",
            referrer=event.get("referer", "") or "",
            target=target_name or event.get("target"),
            attack_label=event.get("attack"),
            time_ms=int(epoch * 1000) if epoch else None,
        )
    except Exception as exc:  # noqa: BLE001
        global _warned
        if not _warned:
            _warned = True
            print(f"[siem] structured emit disabled after error: {exc}")
