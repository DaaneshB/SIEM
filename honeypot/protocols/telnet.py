"""Telnet: offer a login prompt and record what gets typed into it.

This is where IoT botnets live. Mirai and its descendants walk a hardcoded
credential list against port 23, so the usernames and passwords tried are a
direct fingerprint of the family -- and the thing worth graphing.

The prompts are the whole emulation. After the password we always "fail",
because a successful login would mean emulating a shell, and that is Cowrie's
job rather than ours.
"""
from __future__ import annotations

from honeypot.record import MAX_CREDENTIALS

LOGIN_PROMPT = b"\r\nUbuntu 22.04.3 LTS\r\nlogin: "
PASSWORD_PROMPT = b"Password: "
FAILURE = b"\r\nLogin incorrect\r\n"

#: Telnet option negotiation bytes (IAC ...). Stripped so they do not end up
#: in a credential field as mojibake.
IAC = 0xFF


def _strip_telnet_negotiation(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(data):
        if data[i] == IAC:
            # IAC + command (+ option). Skip up to 3 bytes; a truncated
            # sequence at the end of the buffer just ends the loop.
            i += 3 if i + 2 < len(data) else len(data)
            continue
        out.append(data[i])
        i += 1
    return bytes(out)


def _line(data: bytes) -> str:
    return _strip_telnet_negotiation(data).decode(
        "utf-8", errors="replace").strip("\r\n\x00 ")


def handle(sock, observation, read) -> None:
    # Up to MAX_CREDENTIALS down one connection. Real botnets try several
    # pairs before reconnecting, and each one is the interesting data; three
    # was an arbitrary limit that threw most of a brute-force run away.
    attempts = 0
    try:
        while attempts < MAX_CREDENTIALS:
            sock.sendall(LOGIN_PROMPT)
            username = read(until=b"\n")
            if not username:
                break
            sock.sendall(PASSWORD_PROMPT)
            password = read(until=b"\n")
            if password is None:
                password = b""
            observation.credentials.append([_line(username), _line(password)])
            attempts += 1
            sock.sendall(FAILURE)
    except OSError:
        pass
    observation.detail["login_attempts"] = str(attempts)
    observation.detail["phase"] = "login" if attempts else "connect_only"
