"""Compile Sigma rules to DaaneshB/IPS `Configurations/rules.json`.

Output shape is unchanged from what the IPS ships today:

    [{"name": str, "pattern": str, "ports": [int, ...]}, ...]

One entry per *pattern*, not per rule, because that is what the Aho-Corasick
automaton consumes -- `PatternMatcher` adds each rule's single pattern as one
needle and scopes the hit by `ports`.

**Legacy names are preserved.** Week 1's taxonomy aliases key off the exact
strings in this file, and those strings appear in every historical
ips_events.log line. A pattern with a `legacy_rule_names` entry compiles under
its original name; a new pattern gets a generated name derived from the Sigma
rule title. So the Sigma source is idiomatic and the compiled artefact stays
backwards compatible.

Field-bound rules (anything without a `keywords:` selection) cannot compile
here -- the IPS inspects raw packet payload and has no parsed fields to bind
to. They are reported as skipped, never silently dropped.
"""
from __future__ import annotations

import json
from typing import Any, Iterable

from soc_core.detect.sigma import SigmaRule


def _generated_name(rule: SigmaRule, pattern: str, index: int) -> str:
    """Name for a pattern with no legacy mapping.

    Includes the pattern index so two new patterns on one rule don't collide,
    and stays stable as long as the pattern order in the YAML does.
    """
    return f"{rule.title} [{index}]"


def compile_ips(rules: Iterable[SigmaRule]) -> tuple[list[dict[str, Any]], list[str]]:
    """Return (rules.json entries, skipped-rule notes)."""
    entries: list[dict[str, Any]] = []
    skipped: list[str] = []
    notes_threshold: list[str] = []
    seen_patterns: dict[str, str] = {}

    for rule in rules:
        if rule.custom.get("kind") == "threshold":
            # A threshold rule still compiles its keywords here. The keywords
            # identify *candidates*; the rate logic escalates them, and that
            # runs over the store because it needs state.
            #
            # Excluding the whole rule was the first attempt and it was wrong:
            # the sensors then produced no candidate events, so the threshold
            # had nothing to aggregate and could never fire. The base detection
            # has to exist for the correlation to have inputs -- which is how
            # correlation works everywhere else too.
            notes_threshold.append(
                f"{rule.title}: threshold rule -- keywords compiled as candidate "
                f"detections; the rate logic runs in soc-sigma thresholds"
            )
        if "ips" not in rule.compiles_to:
            skipped.append(f"{rule.title}: excluded by x-soc-platform.targets")
            continue
        if not rule.is_keyword_rule:
            skipped.append(
                f"{rule.title}: field-bound selection, no equivalent on the "
                f"IPS packet path (no parsed fields to bind to)"
            )
            continue
        if not rule.ports:
            skipped.append(f"{rule.title}: no x-soc-platform.ports, cannot scope capture")
            continue

        legacy = rule.legacy_rule_names
        for index, pattern in enumerate(rule.keywords):
            if pattern in seen_patterns:
                # Two rules claiming one literal would make the automaton's
                # hit ambiguous -- first-match wins and the second rule is
                # dead. Report it instead.
                skipped.append(
                    f"{rule.title}: pattern {pattern!r} already claimed by "
                    f"{seen_patterns[pattern]!r}; dropped to keep matching deterministic"
                )
                continue
            seen_patterns[pattern] = rule.title
            entries.append({
                "name": legacy.get(pattern) or _generated_name(rule, pattern, index),
                "pattern": pattern,
                "ports": sorted(rule.ports),
            })

    return entries, skipped + notes_threshold


def render_ips_json(rules: Iterable[SigmaRule]) -> tuple[str, list[str]]:
    """Serialize to the exact JSON layout the IPS repo commits."""
    entries, skipped = compile_ips(rules)
    return json.dumps(entries, indent=4) + "\n", skipped
