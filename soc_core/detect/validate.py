"""Rule-set validation and the test-vector harness.

Sigma has no standard test format, so this project uses a sidecar convention
inside `x-soc-platform.tests`. Three assertions, and the third is the one that
matters:

  1. Every rule fires on every one of its positives.
  2. No rule fires on any of its negatives.
  3. Every rule *has* both, above a minimum count.

The negatives carry more weight than the positives. `UNION` as a bare
substring matches "unionized", "reunion" and "communion"; writing the negative
vectors is what forces you to notice that before production does.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional

from soc_core import taxonomy
from soc_core.detect.evaluate import match_text
from soc_core.detect.sigma import SigmaRule

MIN_POSITIVES = 3
MIN_NEGATIVES = 3


@dataclass
class Problem:
    rule: str
    kind: str
    detail: str

    def __str__(self) -> str:
        return f"[{self.kind}] {self.rule}: {self.detail}"


@dataclass
class TestResult:
    rule: str
    positives_passed: int = 0
    positives_failed: list[str] = field(default_factory=list)
    negatives_passed: int = 0
    negatives_failed: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.positives_failed and not self.negatives_failed


def validate_rules(rules: Iterable[SigmaRule]) -> list[Problem]:
    """Structural and metadata checks. Does not run detection."""
    problems: list[Problem] = []
    seen_titles: set[str] = set()

    for rule in rules:
        name = rule.title

        if name in seen_titles:
            problems.append(Problem(name, "duplicate", "two rules share this title"))
        seen_titles.add(name)

        action = rule.custom.get("action")
        if action is not None and action not in ("block", "alert"):
            problems.append(Problem(name, "action",
                                    f"x-soc-platform.action must be block or alert, not {action!r}"))
        for pattern, wanted in rule.pattern_actions.items():
            if wanted not in ("block", "alert"):
                problems.append(Problem(name, "action",
                                        f"pattern_actions[{pattern!r}] must be block or alert, not {wanted!r}"))
            if pattern not in rule.keywords:
                problems.append(Problem(name, "action",
                                        f"pattern_actions names {pattern!r}, which is not one of the rule's keywords"))

        if not rule.technique_uid:
            problems.append(Problem(name, "attack", "no attack.tNNNN tag"))
        if not rule.tactic_uid:
            problems.append(Problem(name, "attack", "no attack.taNNNN tag"))

        cls = rule.attack_class
        if cls == taxonomy.UNKNOWN_UID:
            problems.append(Problem(name, "taxonomy", "no x-soc-platform.attack_class"))
        elif cls not in taxonomy.BY_UID:
            problems.append(Problem(name, "taxonomy", f"unknown attack class {cls!r}"))
        else:
            # The rule's ATT&CK tag and the taxonomy's must agree, or the
            # dashboard's technique breakdown disagrees with its class
            # breakdown and neither is trustworthy.
            expected = taxonomy.get(cls).technique_uid
            if rule.technique_uid and rule.technique_uid != expected:
                problems.append(Problem(
                    name, "attack",
                    f"tagged {rule.technique_uid} but taxonomy class {cls!r} "
                    f"is {expected}",
                ))

        # A legacy name keyed to a pattern the rule no longer carries is an
        # orphan: the name silently disappears from the compiled output and
        # every historical log line using it stops resolving. Caught here
        # because it is invisible everywhere else -- the rule still validates,
        # still compiles, and still passes its own vectors.
        if rule.is_keyword_rule:
            keywords = set(rule.keywords)
            for pattern in rule.legacy_rule_names:
                if pattern not in keywords:
                    problems.append(Problem(
                        name, "legacy",
                        f"legacy_rule_names key {pattern!r} is not one of this "
                        f"rule's keywords, so the name {rule.legacy_rule_names[pattern]!r} "
                        f"will not appear in the compiled output",
                    ))

        # A legacy name must classify to the same place the rule does, or a
        # re-ingested historical log line lands in a different bucket from a
        # live detection of the same thing.
        for pattern, legacy in rule.legacy_rule_names.items():
            got = taxonomy.classify_ips_rule(legacy).uid
            if got != cls:
                problems.append(Problem(
                    name, "legacy",
                    f"pattern {pattern!r} keeps legacy name {legacy!r}, which the "
                    f"taxonomy classifies as {got!r}, not {cls!r}",
                ))

        if not rule.falsepositives:
            problems.append(Problem(
                name, "quality",
                "no falsepositives documented -- every signature has them, and "
                "an undocumented one becomes an unexplained alert at 3am",
            ))

        tests = rule.tests
        if rule.custom.get("kind") == "threshold" and not rule.is_keyword_rule:
            # An aggregate-only threshold rule matches no single line, so line
            # vectors cannot test it. Its threshold block must parse, and its
            # behaviour is pinned by a store-backed test instead
            # (tests/test_threshold_scope.py).
            from soc_core.detect.threshold import ThresholdSpec  # noqa: PLC0415
            try:
                if ThresholdSpec.from_rule(rule) is None:
                    problems.append(Problem(name, "threshold", "kind: threshold with no threshold block"))
            except ValueError as exc:
                problems.append(Problem(name, "threshold", str(exc)))
            continue
        if len(tests["positive"]) < MIN_POSITIVES:
            problems.append(Problem(
                name, "tests",
                f"{len(tests['positive'])} positive vectors, need {MIN_POSITIVES}",
            ))
        if len(tests["negative"]) < MIN_NEGATIVES:
            problems.append(Problem(
                name, "tests",
                f"{len(tests['negative'])} negative vectors, need {MIN_NEGATIVES} "
                f"-- a rule with no negatives is untested against false positives",
            ))

    return problems


def run_tests(rules: Iterable[SigmaRule]) -> list[TestResult]:
    """Run every rule against its own vectors.

    Threshold rules are tested by their keyword list only -- their vectors
    exercise candidate identification, not the rate logic, which needs a
    corpus and lives in tests/test_threshold.py. Testing the keywords still
    matters: a threshold over the wrong candidates is worse than no rule.
    """
    results: list[TestResult] = []
    for rule in rules:
        result = TestResult(rule=rule.title)
        tests = rule.tests
        for vector in tests["positive"]:
            if match_text(rule, vector):
                result.positives_passed += 1
            else:
                result.positives_failed.append(vector)
        for vector in tests["negative"]:
            if match_text(rule, vector):
                result.negatives_failed.append(vector)
            else:
                result.negatives_passed += 1
        results.append(result)
    return results


def cross_check(rules: Iterable[SigmaRule]) -> list[Problem]:
    """Does any rule fire on another rule's negative vectors?

    A negative vector is a request the author asserted is benign. If a
    *different* rule fires on it, either that rule is too broad or the vector
    was a bad choice -- both worth knowing, and neither visible when each rule
    is only tested against itself.
    """
    rules = list(rules)
    problems: list[Problem] = []
    for owner in rules:
        for vector in owner.tests["negative"]:
            for other in rules:
                if other.id == owner.id:
                    continue
                if match_text(other, vector):
                    problems.append(Problem(
                        other.title, "cross",
                        f"fires on {owner.title}'s benign vector {vector!r}",
                    ))
    return problems


def coverage(rules: Iterable[SigmaRule]) -> dict:
    """Rule coverage against the taxonomy and the ATT&CK matrix."""
    rules = list(rules)
    by_class: dict[str, list[str]] = {}
    by_technique: dict[str, list[str]] = {}

    for rule in rules:
        by_class.setdefault(rule.attack_class, []).append(rule.title)
        if rule.technique_uid:
            by_technique.setdefault(rule.technique_uid, []).append(rule.title)

    declared_classes = {
        c.uid for c in taxonomy.all_classes()
        # `shell_command` is what a honeypot command is called when no rule
        # matches it, so a rule for it cannot exist.
        if c.uid not in (taxonomy.UNKNOWN_UID, "shell_command")
    }
    declared_techniques = {
        taxonomy.get(c).technique_uid for c in declared_classes
    }

    return {
        "rules": len(rules),
        "patterns": sum(len(r.keywords) for r in rules),
        "by_class": by_class,
        "by_technique": by_technique,
        "uncovered_classes": sorted(declared_classes - set(by_class)),
        "uncovered_techniques": sorted(declared_techniques - set(by_technique)),
        "legacy_names": sorted(
            {n for r in rules for n in r.legacy_rule_names.values()}
        ),
    }
