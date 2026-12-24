"""The taxonomy's job is to leave nothing unclassified. These tests enforce it."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from soc_core import taxonomy

#: The IPS rules.json is compiled from this repo's own rules/*.yml, so the
#: names it carries are computed here rather than vendored. The hand-kept
#: snapshot that used to live here went stale the day rules.json became a
#: compiler output (34 names vs 96), and nothing noticed because the check
#: against it only ran with IPS_RULES_PATH set.
IPS_RULES_ENV = "IPS_RULES_PATH"
_NESTED_IPS_RULES = Path(__file__).resolve().parents[1] / "IPS" / "Configurations" / "rules.json"


def _compiled_rule_names() -> list[str]:
    pytest.importorskip("yaml")
    from soc_core.detect.compile.ips_json import render_ips_json
    from soc_core.detect.sigma import load_rules

    rendered, _ = render_ips_json(load_rules())
    return [r["name"] for r in json.loads(rendered)]


def _live_rule_names() -> list[str] | None:
    """The sensor's checked-in rules.json: IPS_RULES_PATH, else the nested
    IPS/ checkout when present."""
    env = os.environ.get(IPS_RULES_ENV)
    path = Path(env) if env else _NESTED_IPS_RULES
    if not path.exists():
        return None
    return [r["name"] for r in json.loads(path.read_text(encoding="utf-8"))]


def test_every_ips_rule_is_classified():
    """No IPS signature may resolve to 'unclassified'.

    This is the guardrail that keeps the taxonomy honest as the rule set
    grows: add a signature and forget to classify it, and CI fails here
    rather than the dashboard quietly growing an 'unknown' wedge.
    """
    rule_names = set(_compiled_rule_names()) | set(_live_rule_names() or [])
    unclassified = sorted(
        name for name in rule_names
        if taxonomy.classify_ips_rule(name).uid == taxonomy.UNKNOWN_UID
    )
    assert not unclassified, f"unclassified IPS rules: {unclassified}"


def test_sensor_rules_json_matches_the_compiler_when_available():
    """If the IPS repo is present, its rules.json must be what rules/ compiles to."""
    live = _live_rule_names()
    if live is None:
        pytest.skip(f"no IPS checkout; set {IPS_RULES_ENV} to check the live rules.json")
    assert sorted(live) == sorted(_compiled_rule_names())


def test_every_labctl_label_is_classified():
    for label in taxonomy.LABCTL_ALIASES:
        assert taxonomy.classify_labctl_label(label).uid != taxonomy.UNKNOWN_UID


def test_every_rule_title_a_sensor_can_emit_is_classified():
    """From the rules, not the alias table: labctl's regex rules label an
    event with their title, and two of those were in no table, so a remote
    file inclusion was stored as unclassified, low."""
    from soc_core.detect.sigma import load_rules

    for rule in load_rules():
        got = taxonomy.classify_labctl_label(rule.title)
        if rule.title == "Honeypot Credential Stuffing":
            continue  # aggregate only; no sensor emits it
        assert got.uid == rule.attack_class, rule.title


def test_benign_request_has_no_attack_class():
    """None means benign, not 'unclassified'. The distinction matters:
    unclassified is a gap to fix, benign is the expected majority."""
    assert taxonomy.classify_labctl_label(None) is None


def test_both_projects_agree_on_sql_injection():
    """The headline case: two vendor labels, one class, one technique."""
    from_ips = taxonomy.classify_ips_rule("SQL Injection (Union Based)")
    from_labctl = taxonomy.classify_labctl_label("SQL Injection")
    assert from_ips.uid == from_labctl.uid == "sqli"
    assert from_ips.technique_uid == from_labctl.technique_uid == "T1190"


def test_lookup_is_case_and_whitespace_insensitive():
    assert taxonomy.classify_ips_rule("  sql injection (union based)  ").uid == "sqli"


def test_unknown_rule_degrades_to_unclassified_not_an_exception():
    """A detection pipeline must not crash on an unrecognised label -- the
    alert still has to reach the analyst, visibly unclassified."""
    assert taxonomy.classify_ips_rule("Brand New Signature v2").uid == taxonomy.UNKNOWN_UID


@pytest.mark.parametrize("attack_class", taxonomy.all_classes())
def test_every_class_has_attack_metadata(attack_class):
    assert attack_class.technique_uid.startswith("T")
    assert attack_class.tactic_uid.startswith("TA")
    assert 0 <= attack_class.severity_id <= 99
    ocsf = attack_class.as_ocsf_attack()
    assert ocsf["technique"]["uid"] and ocsf["tactic"]["uid"] and ocsf["version"]


def test_class_uids_are_unique():
    uids = [c.uid for c in taxonomy.all_classes()]
    assert len(uids) == len(set(uids))


def test_alias_targets_all_exist():
    """A typo in an alias table's value would silently unclassify a whole
    family of signatures; catch it here instead."""
    for table in (taxonomy.IPS_RULE_ALIASES, taxonomy.LABCTL_ALIASES):
        for label, uid in table.items():
            assert uid in taxonomy.BY_UID, f"{label!r} -> unknown class {uid!r}"
