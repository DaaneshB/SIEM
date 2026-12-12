"""Per-service handlers.

A handler's only job is to say the minimum that makes a client reveal what it
came to do, then record it. None of them implement their protocol properly
and none of them should: the moment a handler is complete enough to be
*useful* to an attacker, it stops being a honeypot and starts being a
service.

Each handler is a function taking (sock, observation, read_fn) and mutating
the observation. Returning is the end of the conversation.
"""
from __future__ import annotations

from honeypot.protocols import http, rdp, smb, ssh, telnet

HANDLERS = {
    "ssh": ssh.handle,
    "telnet": telnet.handle,
    "http": http.handle,
    "https": http.handle,
    "smb": smb.handle,
    "rdp": rdp.handle,
}

__all__ = ["HANDLERS"]
