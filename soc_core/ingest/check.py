"""`soc-ingest check-vps`: does an attack on the VPS arrive in the store?

Knocks on every honeypot port from here, once, fetches the logs, and looks
for each knock. That covers the whole path: provider network, firewall,
sensor, log, pull key, collector and store.
"""
from __future__ import annotations

import secrets
import socket
import time
from typing import Any, Callable, Optional

#: Port -> the program that must record it.
PORTS = {22: "cowrie", 23: "cowrie", 2323: "cowrie", 80: "honeypot", 443: "honeypot",
         8080: "honeypot", 445: "honeypot", 3389: "honeypot"}
#: Both of them are the source "honeypot" in the store.
SOURCE = "honeypot"


def knock(host: str, port: int, marker: str, timeout: float = 10) -> Optional[str]:
    """One short visit. Returns what went wrong, or None."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as conn:
            if PORTS[port] == "cowrie":
                conn.recv(256)
                if port == 22:
                    conn.sendall(b"SSH-2.0-check\r\n")
            else:
                # The path trips an ipsd rule, so that is tested as well.
                conn.sendall(f"GET /{marker}?id=1'+UNION+SELECT+1 HTTP/1.1\r\n"
                             f"Host: check\r\nConnection: close\r\n\r\n".encode())
                conn.shutdown(socket.SHUT_WR)
                try:
                    conn.recv(256)
                except OSError:
                    pass
    except OSError as exc:
        return exc.strerror or type(exc).__name__
    return None


def _uid(event: dict[str, Any]) -> str:
    return event["metadata"]["uid"]


def recorded(store: Any, since_ms: int, marker: str,
             before: frozenset[str] = frozenset()) -> set[tuple[str, int]]:
    """(source, port) pairs our own visits left in the store. Others may knock
    in the same minute, so only our address counts, and the marker tells us
    which address that is. `before` are the events that were there already."""
    events = [e for e in store.query(since_ms=since_ms, limit=10_000)
              if _uid(e) not in before]
    ours = {e.get("src_endpoint", {}).get("ip") for e in events if marker in str(e)}
    return {(e["metadata"]["log_provider"], e.get("dst_endpoint", {}).get("port"))
            for e in events if e.get("src_endpoint", {}).get("ip") in ours}


def check_vps(host: str, store: Any, collect: Callable[[], None], *,
              expect_ips: bool = True, wait_seconds: float = 60) -> list[tuple[bool, str]]:
    """[(ok, text)] for each port and for ipsd."""
    marker = "check-" + secrets.token_hex(8)
    # The VPS clock may be a little behind ours.
    since_ms = int(time.time() * 1000) - 120_000
    # Fetch what an earlier check left there, so that it cannot count as ours.
    collect()
    before = frozenset(map(_uid, store.query(since_ms=since_ms, limit=100_000)))
    failed = {port: knock(host, port, marker) for port in PORTS}

    wanted = {(SOURCE, port) for port in PORTS if failed[port] is None}
    if expect_ips:
        wanted.add(("ips", 80))
    found: set[tuple[str, int]] = set()
    deadline = time.monotonic() + wait_seconds
    while True:
        collect()
        found = recorded(store, since_ms, marker, before)
        if wanted <= found or time.monotonic() >= deadline:
            break
        time.sleep(5)

    results = []
    for port, sensor in PORTS.items():
        if failed[port] is not None:
            results.append((False, f"port {port}: {failed[port]}"))
        else:
            ok = (SOURCE, port) in found
            results.append((ok, f"port {port}: answered, "
                                + (f"recorded by {sensor}" if ok
                                   else f"but no record from {sensor} arrived")))
    if expect_ips:
        ok = ("ips", 80) in found
        results.append((ok, "ipsd: attack on port 80 "
                            + ("raised an alert" if ok else "raised no alert")))
    return results
