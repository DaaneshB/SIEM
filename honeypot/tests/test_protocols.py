"""What each handler lifts out of a conversation. No network: a handler is a
function of what the client says."""
from __future__ import annotations

from honeypot.protocols import HANDLERS, rdp, smb, telnet
from honeypot.record import MAX_CREDENTIALS, Observation


class Conversation:
    """A client that says `lines` one after the other, then hangs up."""

    def __init__(self, *lines: bytes) -> None:
        self._lines = iter(lines)
        self.heard = b""

    def sendall(self, data: bytes) -> None:
        self.heard += data

    def read(self, until: bytes | None = None) -> bytes:
        return next(self._lines, b"")


def _observe(service: str, *lines: bytes) -> tuple[Observation, bytes]:
    """The record of a client that says `lines`, and what it was told."""
    talk = Conversation(*lines)
    seen = Observation(service=service, src_ip="192.0.2.9", src_port=4444, dst_port=1, time_ms=1)
    HANDLERS[service](talk, seen, talk.read)
    return seen, talk.heard


def test_ssh_records_the_client_banner():
    """The banner exchange is the whole interaction, and it is enough: every
    client names itself before any cryptography happens."""
    seen, heard = _observe("ssh", b"SSH-2.0-libssh_0.9.6\r\n")
    assert heard.startswith(b"SSH-2.0-"), "we must look like an SSH server"
    assert seen.detail == {"client_banner": "SSH-2.0-libssh_0.9.6", "phase": "banner_exchange"}


def test_telnet_records_every_pair():
    """The list a client walks says which program it is, so one pair per
    connection would throw away the identifying part."""
    seen, heard = _observe("telnet", b"alice\r\n", b"first\r\n", b"bob\r\n", b"second\r\n")
    assert seen.credentials == [["alice", "first"], ["bob", "second"]]
    assert heard.count(telnet.FAILURE) == 2


def test_telnet_lines_sent_in_one_packet_are_split():
    """Many clients send every line at once without waiting for prompts; that
    used to be stored as one username holding all of them."""
    seen, _ = _observe("telnet", b"alice\r\nfirst\r\nbob\r\nsecond\r\n")
    assert seen.credentials == [["alice", "first"], ["bob", "second"]]


def test_telnet_option_bytes_do_not_reach_the_username():
    """A client opens with option negotiation, which would turn every record
    into mojibake."""
    options = bytes([telnet.IAC, 253, 24, telnet.IAC, 253, 32])
    seen, _ = _observe("telnet", options + b"alice\r\n", b"first\r\n")
    assert seen.credentials == [["alice", "first"]]


def test_telnet_stops_at_the_cap():
    lines = [b"x\r\n"] * (2 * MAX_CREDENTIALS + 60)
    seen, _ = _observe("telnet", *lines)
    assert len(seen.credentials) == MAX_CREDENTIALS


def test_http_lifts_the_fields_the_detection_rules_use():
    """The request's shape is what the IPS signatures and the Sigma rules were
    written against, so a request to the honeypot needs no rules of its own."""
    seen, _ = _observe("http", b"GET /search?q=shoes&page=2 HTTP/1.1\r\n"
                               b"Host: 198.51.100.7\r\n"
                               b"User-Agent: test-client/1.0\r\n\r\n")
    assert seen.detail["method"] == "GET"
    assert seen.detail["path"] == "/search?q=shoes&page=2"
    assert seen.detail["user-agent"] == "test-client/1.0"


def test_rdp_lifts_the_username():
    """The one interesting field available before any TLS negotiation."""
    seen, _ = _observe("rdp", b"Cookie: " + rdp.COOKIE + b"alice\r\n")
    assert list(seen.detail.values()) == ["connection_request", "alice"]
    assert seen.credentials == [["alice", ""]]


def test_smb_dialects_are_told_apart():
    """The first dialect in 2026 is either a very old host or worth a look."""
    for magic, dialect in ((smb.SMB1_MAGIC, "smb1"), (smb.SMB2_MAGIC, "smb2+"),
                           (b"hello", "unrecognised")):
        seen, _ = _observe("smb", magic)
        assert seen.detail["dialect"] == dialect
