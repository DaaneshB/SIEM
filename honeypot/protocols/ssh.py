"""SSH: send a version banner, record theirs, then stop.

The banner exchange is the entire interaction. It happens before any
cryptography, so it costs nothing and tells us a great deal -- the client
string distinguishes a real OpenSSH user from `libssh`, `Go`, `paramiko` or
one of the Mirai-family scanners that announce themselves plainly.

We never complete a key exchange. Doing so would mean implementing enough SSH
to accept a password, and that is the line where emulation becomes a service.
Cowrie does that part properly, and it is the right tool for it -- phase two
points the same pipeline at Cowrie's logs.
"""
from __future__ import annotations

#: A plausible, unremarkable server. Specific enough to look real, common
#: enough not to be a fingerprint of this honeypot.
BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n"


def handle(sock, observation, read) -> None:
    try:
        sock.sendall(BANNER)
    except OSError:
        return

    data = read()
    if not data:
        observation.detail["phase"] = "connect_only"
        return

    text = data.decode("utf-8", errors="replace")
    first_line = text.split("\n", 1)[0].strip()
    if first_line.startswith("SSH-"):
        observation.detail["client_banner"] = first_line
        observation.detail["phase"] = "banner_exchange"
    else:
        # Not SSH at all. Plenty of scanners fire HTTP or raw probes at 22.
        observation.detail["phase"] = "non_ssh_probe"
