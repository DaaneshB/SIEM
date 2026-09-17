"""Rate-based (threshold) rule tests.

`brute_force` shipped `experimental` in Week 3 because it matched client
libraries and called that brute force. These tests are the definition of the
fix: one request from libssh is not an attack, eight in a minute is.
"""
from __future__ import annotations

import pytest

from soc_core.detect import load_rules
from soc_core.detect.threshold import (
    ThresholdSpec,
    evaluate_threshold,
    hit_to_finding,
    is_threshold_rule,
    run_thresholds,
)
from soc_core.ocsf.base import validate
from soc_core.ocsf.constants import ActionId, DispositionId


@pytest.fixture(scope="module")
def rules():
    return load_rules()


@pytest.fixture
def brute_force(rules):
    return next(r for r in rules if r.attack_class == "brute_force")


def _seed(store, *, ip: str, count: int, spacing_ms: int, start_ms: int = 1_780_000_000_000):
    """Insert `count` brute_force candidate events spaced `spacing_ms` apart."""
    from soc_core import taxonomy
    from soc_core.ocsf.detection_finding import build_detection_finding

    attack = taxonomy.get("brute_force")
    events = [
        build_detection_finding(
            time_ms=start_ms + i * spacing_ms,
            finding_uid=f"{ip}-{i}",
            title="SSH Brute Force Indicator",
            attack=attack,
            src_ip=ip,
            dst_port=22,
            rule_name="SSH Brute Force Indicator",
            source="ips",
            raw=f"attempt {i} from {ip}",
        )
        for i in range(count)
    ]
    for index, event in enumerate(events):
        # Unique per (ip, index, time) so repeated _seed() calls in one test
        # add events rather than colliding on the idempotency key.
        event["metadata"]["uid"] = f"{ip}-{start_ms}-{index}"
    store.insert_many(events)


# --------------------------------------------------------------------------
# spec
# --------------------------------------------------------------------------

def test_brute_force_is_a_threshold_rule_and_no_longer_experimental(brute_force):
    assert is_threshold_rule(brute_force)
    assert brute_force.status == "stable"


def test_only_brute_force_is_a_threshold_rule(rules):
    """A threshold field on a rule that cannot use it is the kind of
    looks-configured-does-nothing state this project keeps refusing."""
    assert [r.title for r in rules if is_threshold_rule(r)] == ["Brute Force Indicator"]


def test_spec_rejects_a_field_that_is_not_indexed(brute_force):
    """Grouping is restricted to indexed columns so a threshold stays one
    indexed scan rather than a table scan per rule."""
    import copy

    rule = copy.deepcopy(brute_force)
    rule.custom["threshold"]["field"] = "http_path"
    with pytest.raises(ValueError, match="not groupable"):
        ThresholdSpec.from_rule(rule)


# --------------------------------------------------------------------------
# evaluation
# --------------------------------------------------------------------------

def test_below_the_threshold_nothing_fires(store, brute_force):
    _seed(store, ip="198.51.100.9", count=7, spacing_ms=1000)
    assert evaluate_threshold(store, brute_force) == []


def test_at_the_threshold_it_fires(store, brute_force):
    _seed(store, ip="198.51.100.9", count=8, spacing_ms=1000)
    hits = evaluate_threshold(store, brute_force)
    assert len(hits) == 1
    assert hits[0].value == "198.51.100.9"
    assert hits[0].count == 8


def test_events_spread_beyond_the_window_do_not_fire(store, brute_force):
    """20 attempts over an hour is a backup job, not a brute-force run."""
    _seed(store, ip="198.51.100.9", count=20, spacing_ms=180_000)
    assert evaluate_threshold(store, brute_force) == []


def test_the_window_slides_rather_than_bucketing(store, brute_force):
    """Fixed buckets are cheaper and wrong at the edges: 7 events at :59 and 7
    at :01 is 14 inside a minute, and a GROUP BY sees two quiet minutes."""
    base = 1_780_000_000_000
    _seed(store, ip="203.0.113.7", count=7, spacing_ms=1000, start_ms=base + 53_000)
    _seed(store, ip="203.0.113.7", count=7, spacing_ms=1000, start_ms=base + 61_000)
    hits = evaluate_threshold(store, brute_force)
    assert len(hits) == 1
    assert hits[0].count >= 8


def test_counts_are_per_group_not_global(store, brute_force):
    """Four IPs with 5 attempts each is 20 events and zero findings."""
    for octet in (10, 11, 12, 13):
        _seed(store, ip=f"198.51.100.{octet}", count=5, spacing_ms=1000)
    assert evaluate_threshold(store, brute_force) == []


def test_several_breaching_groups_each_produce_a_hit(store, brute_force):
    _seed(store, ip="198.51.100.10", count=9, spacing_ms=1000)
    _seed(store, ip="198.51.100.11", count=12, spacing_ms=1000)
    hits = evaluate_threshold(store, brute_force)
    assert {h.value for h in hits} == {"198.51.100.10", "198.51.100.11"}
    assert hits[0].count == 12, "sorted by size, biggest first"


def test_scope_limits_which_events_count(store, brute_force):
    """The rule scopes to attack_class=brute_force. 50 SQLi events from one IP
    must not trip a brute-force threshold."""
    from soc_core import taxonomy
    from soc_core.ocsf.detection_finding import build_detection_finding

    attack = taxonomy.get("sqli")
    for i in range(50):
        event = build_detection_finding(
            time_ms=1_780_000_000_000 + i * 100,
            finding_uid=f"sqli-{i}", title="SQL Injection Attempt",
            attack=attack, src_ip="198.51.100.9", dst_port=80, source="ips",
            raw=f"sqli {i}",
        )
        event["metadata"]["uid"] = f"sqli-{i}"
        store.insert(event)
    assert evaluate_threshold(store, brute_force) == []


def test_rate_per_minute_is_reported(store, brute_force):
    _seed(store, ip="198.51.100.9", count=10, spacing_ms=1000)
    assert evaluate_threshold(store, brute_force)[0].rate_per_minute > 50


def test_evaluation_uses_event_time_not_wall_clock(store, brute_force):
    """A backfill of yesterday's logs must give the same answer as watching
    them live, or a detection depends on when you happened to run it."""
    _seed(store, ip="198.51.100.9", count=9, spacing_ms=1000,
          start_ms=1_600_000_000_000)  # 2020
    assert len(evaluate_threshold(store, brute_force)) == 1


# --------------------------------------------------------------------------
# the finding
# --------------------------------------------------------------------------

def test_a_breach_becomes_one_finding_not_one_per_event(store, brute_force):
    _seed(store, ip="198.51.100.9", count=43, spacing_ms=1000)
    hits = evaluate_threshold(store, brute_force)
    findings = [hit_to_finding(h) for h in hits]
    assert len(findings) == 1
    assert findings[0]["count"] == 43
    assert "43 events from 198.51.100.9" in findings[0]["finding_info"]["title"]


def test_the_finding_is_valid_ocsf_and_reports_observed(store, brute_force):
    """Correlation observed an aggregate; it did not act on anything, so
    claiming a disposition would misreport what happened."""
    _seed(store, ip="198.51.100.9", count=9, spacing_ms=1000)
    finding = hit_to_finding(evaluate_threshold(store, brute_force)[0])
    validate(finding)
    assert finding["action_id"] == ActionId.OBSERVED
    assert finding["disposition_id"] == DispositionId.UNKNOWN
    assert finding["start_time"] < finding["end_time"]
    assert finding["metadata"]["log_provider"] == "correlation"


def test_writing_a_breach_twice_is_idempotent(store, brute_force):
    _seed(store, ip="198.51.100.9", count=9, spacing_ms=1000)
    before = store.count()
    hit = evaluate_threshold(store, brute_force)[0]
    assert store.insert(hit_to_finding(hit)) is True
    assert store.insert(hit_to_finding(hit)) is False
    assert store.count() == before + 1


def test_run_thresholds_skips_non_threshold_rules(store, rules, brute_force):
    _seed(store, ip="198.51.100.9", count=9, spacing_ms=1000)
    assert len(run_thresholds(store, rules)) == 1


# --------------------------------------------------------------------------
# the sensors still produce candidates
# --------------------------------------------------------------------------

def test_threshold_rule_keywords_still_compile_to_the_sensors(rules):
    """The first attempt excluded threshold rules from the sensor backends
    entirely, which meant no candidate events existed and the threshold could
    never fire. The base detection has to exist for the correlation to have
    inputs."""
    from soc_core.detect.compile.ips_json import compile_ips
    from soc_core.detect.compile.labctl_py import compile_labctl

    entries, notes = compile_ips(rules)
    assert any("libssh" in e["pattern"] for e in entries)
    assert any("threshold rule" in n for n in notes), "the omission must be visible"

    table, _ = compile_labctl(rules)
    assert any(label == "Brute Force Indicator" for label, _ in table["signatures"])


def test_a_written_finding_does_not_feed_its_own_threshold(store, brute_force):
    """DISCOVERED BY RUNNING `thresholds --write` TWICE.

    The correlation finding carries the attack class it was derived from, so
    storing it put it inside the next evaluation's scope: the second run
    reported 32 events where 31 had happened, and the count would have climbed
    on every run. A detection that counts its own output is a feedback loop,
    and the numbers it reports are false.
    """
    _seed(store, ip="203.0.113.44", count=31, spacing_ms=1000)
    first = evaluate_threshold(store, brute_force)
    assert first[0].count == 31

    store.insert(hit_to_finding(first[0]))

    second = evaluate_threshold(store, brute_force)
    assert second[0].count == 31, "the written finding must not inflate the count"


def test_correlation_findings_are_still_stored_and_queryable(store, brute_force):
    """Excluded from threshold *inputs*, not from the store -- the analyst
    still needs to see them."""
    _seed(store, ip="203.0.113.44", count=9, spacing_ms=1000)
    finding = hit_to_finding(evaluate_threshold(store, brute_force)[0])
    assert store.insert(finding)
    assert any(
        e["metadata"]["log_provider"] == "correlation"
        for e in store.query(limit=50)
    )
