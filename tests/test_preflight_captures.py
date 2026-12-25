"""The pre-push guard and packet captures: a made-up one may be stored, a real
one may not. Nothing here comes off a wire."""
import socket
import struct
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import preflight  # noqa: E402


def frame(src="192.0.2.9", dst="198.51.100.1", mac=b"\x02\0\0\0\0\x01", protocol=6,
          body=b"x" * 40, first=0x45, tail=b""):
    v4 = "." in src
    family = socket.AF_INET if v4 else socket.AF_INET6
    if v4:
        ip = struct.pack("!BBHHHBBH", first, 0, 20 + len(body), 0, 0, 64, protocol, 0)
    else:
        ip = struct.pack("!IHBB", 6 << 28, len(body), protocol, 64)
    return (b"\x02\0\0\0\0\x02" + mac + (b"\x08\x00" if v4 else b"\x86\xdd") + ip
            + socket.inet_pton(family, src) + socket.inet_pton(family, dst) + body + tail)


def pcap(*frames, link=1, cut=0, order="<"):
    out = struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    for f in frames:
        out += struct.pack(order + "IIII", 0, 0, len(f), len(f) + cut) + f
    return out


@pytest.mark.parametrize("data", [
    pcap(frame()),
    pcap(frame(), order=">"),
    pcap(frame(), frame(src="203.0.113.7", protocol=17)),
    pcap(frame(src="2001:db8::9", dst="2001:db8::1")),
    pcap(frame(protocol=1, body=b"\x08" + b"\0" * 39)),
    pcap(frame(body=b"x" * 20, tail=b"\0" * 6)),
])
def test_a_made_up_capture_is_accepted(data):
    assert preflight.why_not_made_up(data) is None


@pytest.mark.parametrize("data,why", [
    (pcap(frame(), frame(src="10.0.0.5")), "packet 2: 10.0.0.5 is not"),
    (pcap(frame(dst="10.0.0.5")), "10.0.0.5 is not"),
    (pcap(frame(src="fe80::1", dst="2001:db8::1")), "fe80::1 is not"),
    (pcap(frame(mac=b"\0\0\x5e\0\x53\x01")), "network card"),
    (pcap(frame(protocol=47)), "IP protocol 47"),
    (pcap(frame(src="2001:db8::9", dst="2001:db8::1", protocol=43)), "IP protocol 43"),
    (pcap(frame(protocol=1, body=b"\x03" + b"\0" * 39)), "ICMP other"),
    (pcap(frame(first=0x46)), "not plain"),
    (pcap(frame(tail=b"hidden")), "belong to no packet"),
    (pcap(frame(), cut=1), "cut short"),
    (pcap(frame()) + b"rest", "cut short"),
    (pcap(frame(), link=101), "not Ethernet"),
    (pcap(), "no packets"),
    (b"\x0a\x0d\x0d\x0a" + b"\0" * 40, "not a plain"),
    (b"", "not a plain"),
])
def test_a_capture_that_may_be_real_is_refused(data, why):
    assert why in preflight.why_not_made_up(data)


def fragment(protocol=6, offset=0, body=b"x" * 32):
    """An IPv6 fragment header, and what follows it."""
    return struct.pack("!BBHI", protocol, 0, offset << 3, 1) + body


def v6(protocol, body):
    return frame(src="2001:db8::9", dst="2001:db8::1", protocol=protocol, body=body)


def patched(data, at, new):
    return data[:at] + new + data[at + len(new):]


@pytest.mark.parametrize("data", [
    pcap(frame(src="3fff::1", dst="2001:db8::1")),
    pcap(frame(protocol=1, body=b"\0" * 40)),
    pcap(v6(58, b"\x80" + b"\0" * 39)),
    pcap(v6(58, b"\x81" + b"\0" * 39)),
    pcap(v6(44, fragment(offset=4))),
    pcap(v6(44, fragment(58, body=b"\x80" + b"\0" * 31))),
    pcap(patched(frame(protocol=1, body=b"\x08" + b"\0" * 39), 20, b"\x20\0")),
])
def test_other_made_up_packets_are_accepted(data):
    assert preflight.why_not_made_up(data) is None


@pytest.mark.parametrize("data,why", [
    (pcap(frame())[:20], "not a plain"),
    (pcap(frame())[:-1], "cut short"),
    (pcap(b"\x02" * 33), "cut short"),
    (pcap(patched(frame(), 0, b"\0")), "network card"),
    (pcap(patched(frame(), 12, b"\x08\x06")), "not plain"),
    (pcap(patched(v6(6, b"x" * 40), 12, b"\x08\x06")), "not plain"),
    (pcap(patched(v6(6, b"x" * 40), 14, b"\x40")), "not plain"),
    (pcap(v6(6, b"")[:-1]), "not plain"),
    (pcap(v6(58, b"\x01" + b"\0" * 39)), "ICMP other"),
    (pcap(v6(44, fragment(58, 4, b"\x80" * 32))), "ICMP other"),
    (pcap(v6(44, fragment(47))), "IP protocol 47"),
    (pcap(v6(44, b"x" * 7)), "IP protocol 44"),
    (pcap(patched(frame(protocol=1, body=b"\x08" * 40), 20, b"\0\x04")), "ICMP other"),
    (pcap(frame(protocol=1, body=b"")), "ICMP other"),
    (pcap(patched(frame(dst="192.0.2.0", body=b"\0" * 20), 16, b"\0\x13")), "belong to no packet"),
    (pcap(patched(frame(), 16, b"\xff\xff")), "belong to no packet"),
    (pcap(frame(body=b"x" * 20, tail=b"hidden")), "belong to no packet"),
    (pcap(frame(tail=b"\0" * 6)), "belong to no packet"),
    (pcap(frame(src="2001:4860::1", dst="2001:db8::1")), "2001:4860::1 is not"),
])
def test_other_packets_that_may_be_real_are_refused(data, why):
    assert why in preflight.why_not_made_up(data)


@pytest.fixture
def repo(tmp_path):
    def git(*args):
        done = subprocess.run(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
             "-c", "commit.gpgsign=false", *args],
            cwd=tmp_path, check=True, capture_output=True, text=True, env=preflight._clean_env())
        return done.stdout.strip()

    git("init", "-q")
    return tmp_path, git


def store(repo, name, data):
    path, git = repo
    (path / name).parent.mkdir(exist_ok=True)
    (path / name).write_bytes(data)
    git("add", name)


def findings(repo):
    return " ".join(preflight.check_tracked_artefacts(repo[0]).findings)


def test_a_capture_is_judged_in_the_index_and_in_every_commit(repo):
    git = repo[1]
    store(repo, "demo.pcap", pcap(frame()))
    git("commit", "-qm", "made up")
    assert findings(repo) == ""

    store(repo, "demo.pcap", pcap(frame(src="10.0.0.5")))
    assert "10.0.0.5" in findings(repo), "staged is enough"
    git("commit", "-qm", "real")
    store(repo, "demo.pcap", pcap(frame()))
    git("commit", "-qm", "made up again")
    assert "10.0.0.5" in findings(repo) and "in history as" in findings(repo)


def test_a_capture_too_large_to_check_is_refused(repo, monkeypatch):
    data = pcap(frame())
    monkeypatch.setattr(preflight, "MAX_BLOB_BYTES", len(data) - 1)
    store(repo, "demo.pcap", data)
    assert "too large to check" in findings(repo)


def test_a_folder_or_submodule_named_like_a_capture_hides_nothing_else(repo):
    git = repo[1]
    store(repo, "day1.pcap/readme.txt", b"x")
    store(repo, "id.pem", b"x")
    git("commit", "-qm", "folder")
    git("update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",sub.pcap")
    found = findings(repo)
    assert "sub.pcap" in found and "day1.pcap" in found and "id.pem" in found
