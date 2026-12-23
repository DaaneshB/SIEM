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
    store_hits,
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


def test_only_the_rate_rules_are_threshold_rules(rules):
    """A threshold field on a rule that cannot use it is the kind of
    looks-configured-does-nothing state this project keeps refusing."""
    assert sorted(r.title for r in rules if is_threshold_rule(r)) == [
        "Brute Force Indicator", "Honeypot Credential Stuffing"]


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


def test_a_long_breach_is_titled_with_the_time_it_covers():
    from soc_core.detect.threshold import ThresholdHit

    hit = ThresholdHit(rule_title="R", rule_id="r", attack_class="brute_force",
                       field="src_ip", value="198.51.100.9", count=407,
                       window_seconds=60, first_ms=0, last_ms=19_800_000)
    title = hit_to_finding(hit)["finding_info"]["title"]
    assert title == "R: 407 events from 198.51.100.9 over 330 min"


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


# --------------------------------------------------------------------------
# a set of classes in scope (Honeypot Credential Stuffing)
# --------------------------------------------------------------------------

def _seed_class(store, *, ip, attack_class, source, count, start_ms, spacing_ms=10_000):
    from soc_core import taxonomy
    from soc_core.ocsf.detection_finding import build_detection_finding

    events = []
    for i in range(count):
        event = build_detection_finding(
            time_ms=start_ms + i * spacing_ms, finding_uid=f"{ip}-{attack_class}-{i}",
            title="TELNET credential attempt", attack=taxonomy.get(attack_class),
            src_ip=ip, dst_port=23, rule_name=None, source=source,
            raw=f"{attack_class} {i} from {ip}")
        event["metadata"]["uid"] = f"{ip}-{attack_class}-{source}-{start_ms}-{i}"
        events.append(event)
    store.insert_many(events)


@pytest.fixture
def stuffing(rules):
    return next(r for r in rules if r.title == "Honeypot Credential Stuffing")


def test_a_bot_that_tries_one_password_per_connection_is_counted(store, stuffing):
    """The gap brute_force.yml documents: single-pair sessions are
    credential_access, so a brute_force-only scope never counted them."""
    _seed_class(store, ip="203.0.113.50", attack_class="credential_access",
                source="honeypot", count=3, start_ms=1_780_000_000_000)
    _seed_class(store, ip="203.0.113.50", attack_class="brute_force",
                source="honeypot", count=2, start_ms=1_780_000_030_000)
    hits = evaluate_threshold(store, stuffing)
    assert [(h.value, h.count) for h in hits] == [("203.0.113.50", 5)]


def test_the_set_scope_still_excludes_other_classes_and_sources(store, stuffing):
    _seed_class(store, ip="198.51.100.60", attack_class="credential_access",
                source="honeypot", count=4, start_ms=1_780_000_000_000)
    # Neither of these may make up the fifth event.
    _seed_class(store, ip="198.51.100.60", attack_class="scanner",
                source="honeypot", count=3, start_ms=1_780_000_000_000)
    _seed_class(store, ip="198.51.100.60", attack_class="credential_access",
                source="ips", count=3, start_ms=1_780_000_000_000)
    assert evaluate_threshold(store, stuffing) == []


def test_an_aggregate_only_rule_never_fires_on_a_single_event(stuffing):
    from soc_core.detect.evaluate import matches
    assert not matches(stuffing, {"source": "honeypot", "raw_data": "anything"})


def test_a_set_scope_with_an_unknown_class_is_refused(stuffing):
    import copy
    rule = copy.deepcopy(stuffing)
    rule.custom["threshold"]["scope"]["attack_class"] = ["brute_force", "not_a_class"]
    with pytest.raises(ValueError, match="known classes"):
        evaluate_threshold(None, rule)


# --------------------------------------------------------------------------
# review finding 7: every burst, and a growing burst is one finding
# --------------------------------------------------------------------------

def test_a_burst_that_grows_between_runs_is_one_finding_updated(store, brute_force):
    """Run 1 saw 10 attempts; by run 2 the same burst had 14. The uid used to
    carry the window's last timestamp, so run 2 wrote a second finding."""
    base = 1_780_000_000_000
    _seed(store, ip="198.51.100.20", count=10, spacing_ms=1000, start_ms=base)
    first = evaluate_threshold(store, brute_force)
    assert store.upsert(hit_to_finding(first[0])) == "inserted"

    _seed(store, ip="198.51.100.20", count=4, spacing_ms=1000, start_ms=base + 10_000)
    before = store.count()
    second = evaluate_threshold(store, brute_force)
    assert len(second) == 1 and second[0].count == 14
    assert store.upsert(hit_to_finding(second[0])) == "updated"
    assert store.upsert(hit_to_finding(second[0])) == "unchanged"
    assert store.count() == before


def test_a_second_smaller_burst_later_is_its_own_finding(store, brute_force):
    """A separate burst of 9, ten minutes after one of 14, from the same
    address used to produce nothing: only the largest window was kept."""
    base = 1_780_000_000_000
    _seed(store, ip="198.51.100.21", count=14, spacing_ms=1000, start_ms=base)
    _seed(store, ip="198.51.100.21", count=9, spacing_ms=1000, start_ms=base + 600_000)
    hits = sorted(evaluate_threshold(store, brute_force), key=lambda h: h.first_ms)
    assert [h.count for h in hits] == [14, 9]
    assert hits[1].first_ms == base + 600_000
    uids = {hit_to_finding(h)["metadata"]["uid"] for h in hits}
    assert len(uids) == 2


def test_breaches_helper_edges():
    from soc_core.detect.threshold import _breaches

    assert _breaches([], 3, 1000) == []
    assert _breaches([0, 10, 20], 3, 1000) == [(3, 0, 20)]
    # Two bursts separated by more than the window.
    assert _breaches([0, 1, 2, 5000, 5001, 5002], 3, 1000) == [(3, 0, 2), (3, 5000, 5002)]
    # Slow lead-in is not counted into the breach.
    assert _breaches([0, 900, 1800, 1801, 1802], 3, 1000) == [(4, 900, 1802)]
    assert _breaches([0, 1500, 3000, 3001, 3002], 3, 1000) == [(3, 3000, 3002)]


def test_a_late_log_widens_a_finding_instead_of_adding_one(store, brute_force):
    """One sensor's log can arrive after another's. Events before a reported
    burst, or between two of them, used to leave the old findings behind."""
    base = 1_780_000_000_000
    ip = "198.51.100.22"

    def findings():
        store_hits(store, evaluate_threshold(store, brute_force))
        found = store.query(source="correlation")
        return sorted((e["start_time"] - base, e["end_time"] - base, e["count"],
                       e["metadata"]["uid"]) for e in found)

    _seed(store, ip=ip, count=10, spacing_ms=1000, start_ms=base + 100_000)
    [(_, _, _, uid)] = findings()
    _seed(store, ip=ip, count=10, spacing_ms=1000, start_ms=base + 300_000)
    assert len(findings()) == 2
    _seed(store, ip=ip, count=5, spacing_ms=10_000, start_ms=base + 50_000)
    assert findings()[0] == (50_000, 109_000, 15, uid)
    _seed(store, ip=ip, count=20, spacing_ms=10_000, start_ms=base + 110_000)
    assert findings() == [(50_000, 309_000, 45, uid)]
    assert findings() == [(50_000, 309_000, 45, uid)], "not stable"


def test_overlapping_findings_of_an_older_version_are_not_added_up(store, brute_force):
    base = 1_780_000_000_000
    _seed(store, ip="198.51.100.23", count=50, spacing_ms=1000, start_ms=base)
    [hit] = evaluate_threshold(store, brute_force)
    store.upsert(hit_to_finding(hit))
    hit.first_ms, hit.count, hit.finding_uid = base + 5000, 45, "older"
    store.upsert(hit_to_finding(hit))
    for _ in range(2):
        store_hits(store, evaluate_threshold(store, brute_force))
        [finding] = store.query(source="correlation")
        assert (finding["count"], finding["start_time"]) == (50, base)
