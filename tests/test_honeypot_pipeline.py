"""Honeypot observations through the mapper into the store.

The property that matters: a honeypot event is not a special case. It uses
the same taxonomy, the same OCSF classes and the same uid derivation as the
lab range, so one query spans both. If that stops being true, the dashboard
needs a second code path for every panel.
"""
from __future__ import annotations

import json

import pytest

from soc_core import geoip
from soc_core.mappers import honeypot as honeypot_mapper
from soc_core.store import EventStore


def _record(**overrides):
    base = {
        "service": "telnet", "src_ip": "203.0.113.9", "src_port": 51234,
        "dst_port": 23, "time_ms": 1796000000000, "duration_ms": 120,
        "bytes_received": 40, "bytes_captured": 40, "truncated": False,
        "payload": "", "payload_hex": "", "credentials": [],
        "detail": {"phase": "login"},
    }
    base.update(overrides)
    return base


@pytest.mark.parametrize("record,expected_class", [
    (_record(credentials=[["root", "xc3511"], ["admin", "admin"]]), "brute_force"),
    (_record(credentials=[["root", "x"]]), "credential_access"),
    (_record(service="smb", dst_port=445,
             detail={"phase": "negotiate", "dialect": "smb1"}), "exploit_public_app"),
    (_record(service="smb", dst_port=445,
             detail={"phase": "negotiate", "dialect": "smb2+"}), "network_discovery"),
    (_record(service="ssh", dst_port=22,
             detail={"phase": "connect_only"}), "scanner"),
])
def test_classification_uses_the_existing_taxonomy(record, expected_class):
    """No new attack classes. A honeypot sees the same behaviours the lab
    range does; inventing a parallel taxonomy is how two halves of one
    system start disagreeing about what an event is."""
    event = honeypot_mapper.map_record(record)
    labels = [e["value"] for e in event.get("enrichments", [])
              if e["name"] == "attack_class"]
    assert labels == [expected_class]


def test_an_http_probe_classifies_as_it_would_against_the_lab():
    """The strongest form of the same argument: a path-traversal probe
    arriving at the honeypot must classify exactly as one arriving at
    juice-shop, through the same classifier, with no honeypot-specific
    rule."""
    from soc_core.mappers import labctl as labctl_mapper

    path = "/index.php?file=../../etc/passwd"
    honeypot_event = honeypot_mapper.map_record(_record(
        service="http", dst_port=80,
        detail={"phase": "request", "method": "GET", "path": path,
                "user-agent": "curl/8"}))

    lab_line = (f'203.0.113.9 - - [09/Dec/2026:19:00:01 +0000] '
                f'"GET {path} HTTP/1.1" 404 120 "-" "curl/8"')
    lab_event = labctl_mapper.map_line(lab_line, target="juice-shop")

    def label(event):
        return [e["value"] for e in event.get("enrichments", [])
                if e["name"] == "attack_class"]

    assert label(honeypot_event) == label(lab_event) == ["path_traversal"]
    assert honeypot_event["class_uid"] == lab_event["class_uid"] == 4002


def test_events_are_idempotent_on_re_ingest(tmp_path):
    """The pull collector re-fetches on a crash between fetch and write, so
    re-ingesting the same lines must insert nothing the second time."""
    lines = [json.dumps(_record(time_ms=1796000000000 + i,
                                credentials=[["root", f"pw{i}"]]))
             for i in range(10)]
    log = tmp_path / "honeypot.ndjson"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with EventStore(str(tmp_path / "hp.db")) as store:
        first = store.insert_many(honeypot_mapper.map_file(str(log)))
        second = store.insert_many(honeypot_mapper.map_file(str(log)))
        assert first.inserted == 10
        assert second.inserted == 0
        assert store.count() == 10


def test_honeypot_and_lab_events_share_one_query(tmp_path):
    """The payoff. An address that hits the honeypot and the lab range
    appears in correlation without either side knowing about the other."""
    from soc_core.mappers import labctl as labctl_mapper

    attacker = "203.0.113.9"
    honeypot_events = [
        honeypot_mapper.map_record(_record(
            src_ip=attacker, time_ms=1796000000000 + i * 1000,
            credentials=[["root", f"pw{i}"]]))
        for i in range(5)]
    lab_lines = [
        f'{attacker} - - [09/Dec/2026:19:00:0{i} +0000] '
        f'"GET /admin{i} HTTP/1.1" 404 1{i} "-" "curl/8"'
        for i in range(5)]

    with EventStore(str(tmp_path / "both.db")) as store:
        store.insert_many(honeypot_events)
        store.insert_many(
            e for e in (labctl_mapper.map_line(l, target="juice-shop")
                        for l in lab_lines) if e)
        sources = store.stats()["by_source"]
        assert sources.get("honeypot") == 5
        assert sources.get("labctl") == 5


def test_a_malformed_line_is_skipped_not_fatal(tmp_path):
    """A log written by a process under attack will contain partial lines."""
    log = tmp_path / "honeypot.ndjson"
    log.write_text(
        json.dumps(_record(credentials=[["a", "b"]])) + "\n"
        + '{"service": "telnet", "incomplete\n'
        + "not json at all\n"
        + json.dumps(_record(time_ms=1796000009999,
                             credentials=[["c", "d"]])) + "\n",
        encoding="utf-8")
    events = list(honeypot_mapper.map_file(str(log)))
    assert len(events) == 2


# ---------------------------------------------------------------------------
# Geolocation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("address,code,mappable", [
    ("203.0.113.9", "documentation", False),
    ("198.51.100.4", "documentation", False),
    ("192.0.2.1", "documentation", False),
    ("192.168.1.1", "private", False),
    ("10.0.0.1", "private", False),
    ("127.0.0.1", "loopback", False),
    ("100.64.0.1", "cgnat", False),
    ("2001:db8::1", "documentation", False),
    ("not-an-address", "unknown", False),
    (None, "unknown", False),
])
def test_unmappable_addresses_are_never_given_coordinates(address, code, mappable):
    """The classic geolocation failure is putting an address with no location
    at 0,0 -- a marker in the Gulf of Guinea, "Null Island". Every lab event
    in this project uses RFC 5737 documentation addresses, so a naive map
    would place the entire lab range there."""
    geoip.reset()
    location = geoip.locate(address)
    assert location.country_code == code
    assert location.mappable is mappable


def test_geoip_says_plainly_when_it_cannot_locate(monkeypatch):
    """An empty map must explain itself rather than looking broken."""
    monkeypatch.delenv(geoip.GEOIP_DB_ENV, raising=False)
    geoip.reset()
    assert geoip.available() is False
    assert "no geo database" in geoip.status()
