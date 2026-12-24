"""HTTP: answer plausibly, record the whole request.

The richest of the handlers, because an HTTP request carries its intent in
plain text: the path says what is being probed (`/.env`, `/wp-login.php`,
`/shell.php`, `/.git/config`), the user-agent names the scanner, and the body
carries the exploit. Log4Shell arrives in a header; command injection arrives
in a query string.

This is also the handler whose output flows straight into the existing
detection path -- the SIEM's 95 IPS signatures and 12 Sigma rules were
written against exactly this shape of data, so a honeypot request classifies
with no new rules at all.

The response is a bare 404 behind a common server banner. Anything richer
risks being useful: serving a real-looking login form invites credential
posts we would then be storing, and serving a directory listing invites
crawling we do not want to encourage.
"""
from __future__ import annotations

RESPONSE = (
    b"HTTP/1.1 404 Not Found\r\n"
    b"Server: nginx/1.18.0 (Ubuntu)\r\n"
    b"Content-Type: text/html\r\n"
    b"Content-Length: 162\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    b"<html>\r\n<head><title>404 Not Found</title></head>\r\n"
    b"<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
    b"<hr><center>nginx/1.18.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n"
)

#: Headers worth lifting into their own field. Everything is kept in the raw
#: payload regardless; these are the ones queries will want.
INTERESTING_HEADERS = (
    "user-agent", "host", "referer", "authorization",
    "x-forwarded-for", "x-api-version", "content-type",
)


def handle(sock, observation, read) -> None:
    data = read()
    if not data:
        observation.detail["phase"] = "connect_only"
        try:
            sock.sendall(RESPONSE)
        except OSError:
            pass
        return

    text = data.decode("utf-8", errors="replace")
    lines = text.split("\r\n")
    request_line = lines[0][:512] if lines else ""
    parts = request_line.split(" ")
    if len(parts) >= 2:
        observation.detail["method"] = parts[0][:16]
        observation.detail["path"] = parts[1][:512]
    if len(parts) >= 3:
        observation.detail["protocol"] = parts[2][:16]
    observation.detail["request_line"] = request_line
    observation.detail["phase"] = "request"

    for line in lines[1:]:
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        name = name.strip().lower()
        if name in INTERESTING_HEADERS:
            observation.detail[name] = value.strip()[:512]

    try:
        sock.sendall(RESPONSE)
    except OSError:
        pass
