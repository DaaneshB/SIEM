"""RDP: record the connection request, answer nothing.

Port 3389 attracts credential sprayers and BlueKeep-era scanners. The opening
X.224 Connection Request often carries a `mstshash=` cookie containing the
username the client intends to use -- which is the one genuinely interesting
field available before any TLS negotiation.
"""
from __future__ import annotations

COOKIE = b"mstshash="


def handle(sock, observation, read) -> None:
    data = read()
    if not data:
        observation.detail["phase"] = "connect_only"
        return

    observation.detail["phase"] = "connection_request"
    index = data.find(COOKIE)
    if index != -1:
        tail = data[index + len(COOKIE):]
        for terminator in (b"\r", b"\n", b"\x00"):
            cut = tail.find(terminator)
            if cut != -1:
                tail = tail[:cut]
        username = tail.decode("utf-8", errors="replace")[:128]
        if username:
            observation.detail["mstshash"] = username
            observation.credentials.append([username, ""])
