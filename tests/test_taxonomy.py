"""The taxonomy's job is to leave nothing unclassified. These tests enforce it."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from soc_core import taxonomy

#: Vendored from DaaneshB/IPS Configurations/rules.json. If the IPS repo is
#: checked out alongside this one, IPS_RULES_PATH points at the real file and
#: the coverage test runs against the live rule set instead.
IPS_RULES_ENV = "IPS_RULES_PATH"


def _live_rule_names() -> list[str] | None:
    path = os.environ.get(IPS_RULES_ENV)
    if not path or not Path(path).exists():
        return None
    return [r["name"] for r in json.loads(Path(path).read_text())]


#: Snapshot of every rule name in rules.json at the time of writing (34 rules).
KNOWN_IPS_RULES = [
    "SQL Injection (Union Based)", "SQL Injection (Boolean Blind)",
    "SQL Injection (Time-Based)", "SQL Injection (Stacked Queries)",
    "SQL Injection (Comment-Based)", "Cross-Site Scripting (XSS)",
    "JavaScript Event Handler Injection", "SVG/XML Injection (XSS)",
    "HTML5 Event Handler Injection", "Directory Traversal (Linux)",
    "Directory Traversal (Windows)", "Path Traversal Dot-Dot",
    "Password File Access (Linux)", "Automated SQL Scanner (sqlmap)",
    "Nikto Web Scanner", "Nmap Service Scan", "Burp Suite Scanner",
    "PHP Reverse Shell", "PHP Web Shell Upload",
    "Remote Code Execution (Log4j)", "RCE (Bash Injection)",
    "Command Injection (Linux)", "Command Injection (Windows)",
    "Command Injection (Backtick)", "Perl Command Injection",
    "Private Key Theft (RSA)", "Private Key Theft (OpenSSH)",
    "AWS Credentials Exposure", "Database Connection String Leak",
    "FTP Bounce Attack", "SSH Brute Force Indicator",
    "XML External Entity (XXE)", "Path Traversal (Absolute Path)",
    "LDAP Injection",
]


def test_every_ips_rule_is_classified():
    """No IPS signature may resolve to 'unclassified'.

    This is the guardrail that keeps the taxonomy honest as the rule set
    grows: add a signature to rules.json and forget to classify it, and CI
    fails here rather than the dashboard quietly growing an 'unknown' wedge.
    """
    rule_names = _live_rule_names() or KNOWN_IPS_RULES
    unclassified = [
        name for name in rule_names
        if taxonomy.classify_ips_rule(name).uid == taxonomy.UNKNOWN_UID
    ]
    assert not unclassified, f"unclassified IPS rules: {unclassified}"


def test_rule_snapshot_matches_live_rules_when_available():
    """If the IPS repo is present, the vendored snapshot must not be stale."""
    live = _live_rule_names()
    if live is None:
        pytest.skip(f"set {IPS_RULES_ENV} to check against the live rules.json")
    assert sorted(live) == sorted(KNOWN_IPS_RULES)


def test_every_labctl_label_is_classified():
    for label in taxonomy.LABCTL_ALIASES:
        assert taxonomy.classify_labctl_label(label).uid != taxonomy.UNKNOWN_UID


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
