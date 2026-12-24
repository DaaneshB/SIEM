"""Mapper tests: real log lines from both projects in, valid OCSF out."""
from __future__ import annotations

import json
import os

import pytest

from soc_core.mappers import ips, labctl
from soc_core.ocsf.base import validate
from soc_core.ocsf.constants import ActionId, DispositionId, Severity

BLOCK_LINE = (
    "[2026-07-03 12:00:06.612] [BLOCK] Blocked IP: 198.51.100.23 "
    "| SRC_IP: 198.51.100.23 | ATTACK: SQL Injection (Comment-Based) "
    "| PORT: 80 | RESPONSE_TIME: 12.44ms"
)
ALERT_LINE = (
    "[2026-07-03 12:00:04.902] [ALERT] Signature match on inbound packet "
    "| SRC_IP: 198.51.100.23 | ATTACK: SQL Injection (Union Based) "
    "| PORT: 80 | RESPONSE_TIME: 1.02ms"
)
BANNER_LINE = "[2026-07-03 12:00:00.000] [INFO] IPS started | Mode: block | Threshold: 5 in 60s"


# --------------------------------------------------------------------------
# IPS mapper
# --------------------------------------------------------------------------

def test_block_line_maps_to_denied_finding():
    event = ips.map_line(BLOCK_LINE)
    validate(event)
    assert event["class_uid"] == 2004
    assert event["action_id"] == ActionId.DENIED
    assert event["disposition_id"] == DispositionId.BLOCKED
    assert event["severity_id"] == Severity.HIGH
    assert event["src_endpoint"]["ip"] == "198.51.100.23"
    assert event["dst_endpoint"]["port"] == 80
    assert event["finding_info"]["attacks"][0]["technique"]["uid"] == "T1190"


def test_alert_line_is_observed_not_denied():
    event = ips.map_line(ALERT_LINE)
    assert event["action_id"] == ActionId.OBSERVED
    assert event["disposition_id"] == DispositionId.UNKNOWN


def test_operational_lines_are_not_findings():
    """INFO/ERROR are real signals for an ops view, but folding them into the
    findings pipeline would inflate every alert count on the dashboard."""
    assert ips.map_line(BANNER_LINE) is None
    assert ips.map_line("[2026-07-03 12:00:52.010] [ERROR] Failed to block IP: 203.0.113.250") is None


def test_banner_pipes_do_not_corrupt_the_message():
    """The startup banner contains ' | ' in its free text. The field scan runs
    right-to-left and only accepts known keys precisely so this survives."""
    parsed = ips.parse_line(BANNER_LINE)
    assert parsed["message"] == "IPS started | Mode: block | Threshold: 5 in 60s"
    assert parsed["src_ip"] is None


def test_response_time_is_preserved_as_enrichment():
    event = ips.map_line(BLOCK_LINE)
    values = {e["name"]: e["value"] for e in event["enrichments"]}
    assert values["response_time_ms"] == "12.44"


def test_non_log_lines_are_skipped():
    assert ips.map_line("") is None
    assert ips.map_line("not a log line at all") is None


def test_timezone_override_shifts_the_timestamp(monkeypatch):
    """The bug this guards: the IPS writes naive local time and the access log
    carries +0000, so without an explicit zone the same incident lands hours
    apart and correlation silently returns nothing."""
    monkeypatch.setenv("SOC_IPS_LOG_TZ", "UTC")
    utc = ips.map_line(BLOCK_LINE)["time"]
    monkeypatch.setenv("SOC_IPS_LOG_TZ", "+05:30")
    plus_530 = ips.map_line(BLOCK_LINE)["time"]
    assert utc - plus_530 == int(5.5 * 3600 * 1000)


def test_bad_timezone_spec_fails_loudly(monkeypatch):
    monkeypatch.setenv("SOC_IPS_LOG_TZ", "Mars/Olympus_Mons")
    with pytest.raises(ValueError, match="SOC_IPS_LOG_TZ"):
        ips.map_line(BLOCK_LINE)


def test_map_file_over_the_sample_corpus(sample_ips_log):
    events = list(ips.map_file(sample_ips_log))
    assert len(events) == 10          # 12 lines, 1 INFO + 1 ERROR excluded
    assert all(e["class_uid"] == 2004 for e in events)
    assert sum(1 for e in events if e["disposition_id"] == DispositionId.BLOCKED) == 2


# --------------------------------------------------------------------------
# labctl mapper
# --------------------------------------------------------------------------

def test_benign_request_maps_to_informational_http_activity():
    line = '192.0.2.14 - - [03/Jul/2026:12:00:12 +0000] "GET /assets/app.js HTTP/1.1" 200 91344 "-" "Mozilla/5.0"'
    event = labctl.map_line(line)
    validate(event)
    assert event["class_uid"] == 4002
    assert event["activity_id"] == 3          # Get
    assert event["severity_id"] == Severity.INFORMATIONAL
    assert event["is_alert"] is False
    assert event["status"] == "Success"


def test_sqli_request_is_alerted_but_reported_as_observed():
    """labctl reads the target's access log; it is not inline. Claiming
    'Denied' would misrepresent what the sensor can actually do."""
    line = '198.51.100.23 - - [03/Jul/2026:12:00:05 +0000] "GET /s?q=1 union select 1 HTTP/1.1" 500 244 "-" "curl/8"'
    event = labctl.map_line(line)
    assert event["is_alert"] is True
    assert event["action_id"] == ActionId.OBSERVED
    assert event["disposition_id"] == DispositionId.ALLOWED
    assert event["attacks"][0]["technique"]["uid"] == "T1190"
    assert event["status"] == "Failure"


def test_scanner_user_agent_alone_is_enough():
    line = '198.51.100.23 - - [03/Jul/2026:12:00:03 +0000] "GET / HTTP/1.1" 200 3812 "-" "sqlmap/1.7.2"'
    event = labctl.map_line(line)
    assert event["enrichments"][-1]["value"] == "scanner"


def test_malformed_request_line_does_not_raise():
    """Malformed request lines are common in attack traffic -- that is often
    the point."""
    line = '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GARBAGE" 400 0 "-" "-"'
    event = labctl.map_line(line)
    assert event is not None
    assert event["activity_id"] == 99


def test_target_becomes_the_destination_host():
    line = '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"'
    event = labctl.map_line(line, target="juice-shop")
    assert event["dst_endpoint"]["hostname"] == "juice-shop"


def test_map_file_over_the_sample_corpus(sample_access_log):
    events = list(labctl.map_file(sample_access_log, target="juice-shop"))
    assert len(events) == 12
    alerts = [e for e in events if e["is_alert"]]
    # 12 requests - 3 benign from 192.0.2.14. The Log4Shell request the Week 2
    # rule set missed is now caught, so this is 9, not 8.
    assert len(alerts) == 9


def test_log4shell_is_detected(sample_access_log):
    """CLOSED IN WEEK 3 (was test_known_gap_labctl_misses_log4shell).

    The IPS matched ${jndi: from day one; labctl had no JNDI signature, so the
    same request was critical to one sensor and benign to the other. Both now
    compile from rules/exploit_public_app.yml -- one edit, both sensors. That
    is the argument for detection-as-code in a single test.
    """
    events = list(labctl.map_file(sample_access_log))
    log4shell = [e for e in events if "jndi" in (e.get("raw_data") or "")]
    assert len(log4shell) == 1
    assert log4shell[0]["is_alert"] is True
    assert log4shell[0]["attacks"][0]["technique"]["uid"] == "T1190"
    assert log4shell[0]["enrichments"][-1]["value"] == "exploit_public_app"


def test_url_encoded_payloads_are_detected():
    """CLOSED IN WEEK 3 (was test_known_gap_url_encoded_...).

    Not fixed by adding patterns -- no pattern list fixes encoding. Fixed by
    normalizing the request before matching, once, in one place.
    """
    encoded = ('198.51.100.23 - - [03/Jul/2026:12:00:05 +0000] '
               '"GET /s?q=1%27%20OR%20%271%27=%271 HTTP/1.1" 500 244 "-" "Mozilla/5.0"')
    event = labctl.map_line(encoded)
    assert event["is_alert"] is True
    assert event["enrichments"][-1]["value"] == "sqli"


def test_normalization_decodes_once_not_recursively():
    """Recursive decoding is its own vulnerability class: %2525 collapses to
    %, and the matcher inspects a string the client never sent -- inventing
    detections for attacks that did not happen."""
    assert "%25" in labctl.normalize("%2525")
    assert labctl.normalize("%2525").count("\n") == 1


def test_benign_traffic_that_used_to_false_positive():
    """The inherited rules.json patterns fired on ordinary traffic: bare UNION
    matched 'credit-unions', bare password= matched every login POST, bare
    =http:// matched every OAuth redirect. Tightened in Week 3, pinned here.
    """
    benign = [
        '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET /api/credit-unions?state=CA HTTP/1.1" 200 1 "-" "Mozilla/5.0"',
        '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "POST /login?password=hunter2 HTTP/1.1" 200 1 "-" "Mozilla/5.0"',
        '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET /oauth/authorize?redirect_uri=https://app.example.com/cb HTTP/1.1" 302 1 "-" "Mozilla/5.0"',
        '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] "GET /church/communion-times HTTP/1.1" 200 1 "-" "Mozilla/5.0"',
    ]
    for raw in benign:
        event = labctl.map_line(raw)
        assert event["is_alert"] is False, f"false positive on {raw}"


def test_mapper_and_labctl_share_one_rule_source():
    """Week 2 asserted the two vendored signature tables still agreed. Week 3
    removes the possibility of disagreement -- both are generated from the same
    Sigma rules -- so the check becomes: is the mapper actually using them?"""
    labctl.reset_rule_cache()
    labctl.classify({"path": "/", "raw_request": "GET / HTTP/1.1"})
    assert labctl.SIGNATURES_SOURCE == "sigma"


def test_mapper_falls_back_when_the_rule_set_is_unavailable(monkeypatch):
    """A collector that refuses to parse logs because a rule file is missing is
    worse than one that falls back to a known-good baseline."""
    labctl.reset_rule_cache()
    monkeypatch.setattr(labctl, "_sigma_rules", lambda: None)
    event = labctl.parse_line(
        '192.0.2.1 - - [03/Jul/2026:12:00:00 +0000] '
        '"GET /s?q=1 union select 1 HTTP/1.1" 500 1 "-" "-"'
    )
    assert labctl.classify(event) == "SQL Injection"
    labctl.reset_rule_cache()


def test_an_unparseable_timestamp_is_dropped_not_stamped_with_zero():
    """One bad line used to poison the whole time axis.

    It fell back to epoch 0, putting the event in January 1970, which made
    the store's span 56 years, which made `auto_bucket_seconds` jump from 1
    second to 86,400 -- so the timeline chart collapsed to daily bars for
    *every* event in the store, and the event itself was invisible to any
    windowed query. `parse_line`'s comment promised to mark such a time as
    "an assumption, not a fact", and nothing marked it.
    """
    from soc_core.mappers import labctl as labctl_mapper

    bad = ('203.0.113.9 - - [not-a-timestamp] "GET /b HTTP/1.1" 200 10 '
           '"-" "curl/8"')
    assert labctl_mapper.map_line(bad, target="t") is None

    good = ('203.0.113.9 - - [09/Dec/2026:19:00:01 +0000] "GET /a HTTP/1.1" '
            '200 10 "-" "curl/8"')
    event = labctl_mapper.map_line(good, target="t")
    assert event is not None and event["time"] > 0


def test_a_dropped_timestamp_does_not_move_the_bucket_ladder(tmp_path):
    """The symptom, asserted end to end rather than at the mapper."""
    from soc_core.mappers import labctl as labctl_mapper
    from soc_core.store import EventStore

    good = ('203.0.113.9 - - [09/Dec/2026:19:00:0{} +0000] "GET /p{} '
            'HTTP/1.1" 200 1{} "-" "curl/8"\n')
    lines = [good.format(i % 10, i, i) for i in range(5)]
    lines.append('203.0.113.9 - - [not-a-timestamp] "GET /b HTTP/1.1" 200 10 '
                 '"-" "curl/8"\n')
    log = tmp_path / "access.log"
    log.write_text("".join(lines), encoding="utf-8")

    with EventStore(str(tmp_path / "bucket.db")) as store:
        store.insert_many(labctl_mapper.map_file(str(log), target="t"))
        assert store.auto_bucket_seconds() < 3600, (
            "one unparseable line must not widen the span to decades")


def test_a_dropped_packet_warning_reaches_the_ops_table():
    """WARNING was in neither mapper, and it has exactly one producer:
    the sniffer's packet-queue-full line. So a sensor shedding packets --
    inspecting less traffic than arrives -- reported status: healthy."""
    from soc_core.mappers import ops as ops_mapper

    line = ("[2026-12-10 03:00:00.000] [WARNING] Packet queue full -- "
            "dropped 4812 packet(s) in the last 5s (9001 total); the sensor "
            "is inspecting less traffic than is arriving")
    record = ops_mapper.map_line(line)
    assert record is not None, "WARNING fell through both mappers"
    assert record["kind"] == "packet_drop"
    assert record["level"] == "WARNING"


def _ipsd(level: str, message: str) -> str:
    return f"[2026-12-23 03:00:00.000] [{level}] {message}"


def test_ipsd_health_and_loss_lines_get_their_own_kinds():
    """The health line names a mode and packets not inspected. Read as a
    startup it would count a restart every minute, and as a loss it would
    mark a healthy sensor degraded for good."""
    from soc_core.mappers import ops as ops_mapper

    health = ("Health: {}; mode alert on eth0; rules 112 (af6c5a70cf83d440); captured 9, "
              "inspected 4, empty 5, other 0, waiting 0; not inspected: kernel 0, queue 0, "
              "panics 0, fragments 0, unparsed 0; connections 3, evicted 0, encrypted 0, gaps 0, "
              "tables lost 0; alerts written 1, folded 0 into 0 lines, untold 0; log "
              "lines lost 0; SIEM dropped 0; blocked 0, refused 0, failed 0; up 60s")
    lost = "NOT INSPECTED: 12 packet(s) (since the start: kernel 0, queue 12, panics 0)"
    for level, message, kind in (
            ("INFO", health.format("ok"), "health"),
            ("WARNING", health.format("12 packet(s) not inspected"), "health"),
            ("WARNING", lost, "packet_drop"),
            ("ERROR", "Log file is at its limit of 512 MB; alerts are not written until it is "
                      "rotated", "log_write_failure"),
            ("INFO", "Mode: alert | Threshold: 5 hits in 60s | Workers: 1", "startup")):
        record = ops_mapper.map_line(_ipsd(level, message))
        assert record is not None and record["kind"] == kind, message


def test_ipsd_firewall_lines_get_their_own_kinds():
    """A failed block degrades the sensor; the rest is not a failure of it."""
    from soc_core.mappers import ops as ops_mapper

    for level, message, kind in (
            ("ERROR", "Failed to block IP: 192.0.2.9: nft: Error: Operation not permitted",
             "block_failure"),
            ("WARNING", "Block queue full; dropped 1 block request(s) so far", "block_failure"),
            ("ERROR", "The firewall could not be checked: nft: timed out", "error"),
            ("WARNING", "Firewall repaired: ipsd's nftables table was missing or changed; it is "
                        "back with 3 ban(s)", "warning"),
            ("INFO", "Firewall: nftables table inet ipsd is in place, 3 ban(s) carried over",
             "info"),
            ("INFO", "2 ban(s) were removed by hand and can be made again", "info"),
            ("INFO", "Not blocking 192.0.2.9: no completed TCP connection (possible spoofed "
                     "source)", "info")):
        record = ops_mapper.map_line(_ipsd(level, message))
        assert record is not None and record["kind"] == kind, message


def test_a_folded_ipsd_alert_is_a_finding_like_any_other():
    line = _ipsd("ALERT", "Detected SQL Injection (Union Based) from 192.0.2.9:80, 990 more since "
                          "the last line | SRC_IP: 192.0.2.9 | ATTACK: SQL Injection (Union Based)"
                          " | PORT: 80")
    event = ips.map_line(line)
    assert event is not None
    text = json.dumps(event)
    assert "192.0.2.9" in text and "990 more" in text

