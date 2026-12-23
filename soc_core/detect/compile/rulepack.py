"""Compile Sigma rules to a rule pack for the `socd` Rust collector.

Week 3's decision was *compile, don't interpret*. This is the third backend,
and the only one whose consumer is not Python.

The pack is deliberately flat and pre-normalized:

  * every keyword is already casefolded, so the matcher never lowercases at
    match time;
  * field selections are reduced to `{field, op, values}` triples, so the
    matcher needs no condition grammar;
  * ports are sorted, so a pack diff is a real change and not a reordering.

All of that work happens once, here, instead of once per log line over there.
That is the whole argument for having a compiler.

`FORMAT_VERSION` is checked by socd on load. A collector that half-understands
its rule set is the same failure class as a rule that never fires -- it looks
healthy and protects nothing -- so the version mismatch is fatal, not a
warning.
"""
from __future__ import annotations

import json
from typing import Any, Iterable

from soc_core import taxonomy
from soc_core.detect.sigma import SigmaRule

#: Bump whenever the pack layout changes in a way socd must be aware of.
FORMAT_VERSION = 1

#: Field-bound operators the Rust matcher implements. Anything else is
#: reported as unsupported rather than emitted and silently ignored.
SUPPORTED_OPS = frozenset({"contains", "startswith", "endswith", "equals"})

_MODIFIER_TO_OP = {
    "contains": "contains",
    "startswith": "startswith",
    "endswith": "endswith",
}


def _field_selections(rule: SigmaRule) -> tuple[list[dict[str, Any]], list[str]]:
    """Flatten field-bound selections into {field, op, values} triples."""
    selections: list[dict[str, Any]] = []
    unsupported: list[str] = []

    for name, selection in rule.detection.items():
        if not isinstance(selection, dict):
            continue
        for key, value in selection.items():
            parts = key.split("|")
            field, modifiers = parts[0], [m for m in parts[1:] if m != "all"]
            require_all = "all" in parts[1:]

            if not modifiers:
                op = "equals"
            elif len(modifiers) == 1 and modifiers[0] in _MODIFIER_TO_OP:
                op = _MODIFIER_TO_OP[modifiers[0]]
            else:
                unsupported.append(
                    f"{rule.title}: selection {name}.{key} uses "
                    f"{modifiers} which the socd matcher does not implement"
                )
                continue

            values = value if isinstance(value, list) else [value]
            selections.append({
                "field": field,
                "op": op,
                "require_all": require_all,
                # Pre-folded: the matcher compares against an already-folded
                # haystack and must never fold at match time.
                "values": [str(v).casefold() for v in values],
            })

    return selections, unsupported


def compile_rulepack(rules: Iterable[SigmaRule]) -> tuple[dict[str, Any], list[str]]:
    """Return (rule pack, notes about anything not represented)."""
    rules = list(rules)
    packed: list[dict[str, Any]] = []
    notes: list[str] = []

    for rule in rules:
        if rule.custom.get("kind") == "command":
            notes.append(f"{rule.title}: honeypot shell command rule -- runs in "
                         f"soc_core.mappers.cowrie, socd never sees shell commands")
            continue
        cls = taxonomy.get(rule.attack_class)
        selections, unsupported = _field_selections(rule)
        # A gap socd cannot close, accepted and recorded in the rule itself
        # (x-soc-platform.sensor_gaps). Anything else unsupported fails the
        # compile: a rule that exists in source and is absent from the
        # collector looks fine on every dashboard.
        accepted = "socd" in (rule.custom.get("sensor_gaps") or [])
        prefix = "accepted gap: " if accepted else "UNSUPPORTED: "
        notes.extend(prefix + note for note in unsupported)

        kind = rule.custom.get("kind", "match")
        threshold = rule.custom.get("threshold")

        if kind == "threshold" and not threshold:
            notes.append(f"{rule.title}: kind=threshold but no threshold block")
            continue
        if kind == "threshold" and not rule.is_keyword_rule:
            notes.append(f"{rule.title}: aggregate-only threshold rule, nothing for "
                         f"a per-line matcher to do -- runs in soc-sigma thresholds")
            continue

        entry: dict[str, Any] = {
            "id": rule.id,
            "title": rule.title,
            "kind": kind,
            "attack_class": rule.attack_class,
            "technique_uid": rule.technique_uid or cls.technique_uid,
            "technique_name": cls.technique_name,
            "tactic_uid": rule.tactic_uid or cls.tactic_uid,
            "tactic_name": cls.tactic_name,
            "severity_id": cls.severity_id,
            "level": rule.level,
            "ports": sorted(rule.ports),
            "keywords": [k.casefold() for k in rule.keywords],
            "field_selections": selections,
            "legacy_names": rule.legacy_rule_names,
        }
        if threshold:
            entry["threshold"] = {
                "field": threshold.get("field", "src_ip"),
                "count": int(threshold.get("count", 5)),
                "window_seconds": int(threshold.get("window_seconds", 60)),
                "scope": dict(threshold.get("scope", {}) or {}),
            }

        if kind == "match" and not entry["keywords"] and not selections:
            notes.append(
                f"{prefix}{rule.title}: nothing for the matcher to do -- no keywords "
                f"and no supported field selections"
            )
            continue

        packed.append(entry)

    pack = {
        "version": FORMAT_VERSION,
        "generated_from": f"{len(rules)} Sigma rules",
        "attack_version": taxonomy.ATTACK_VERSION,
        "taxonomy": {
            c.uid: {
                "label": c.label,
                "technique_uid": c.technique_uid,
                "tactic_uid": c.tactic_uid,
                "severity_id": c.severity_id,
            }
            for c in taxonomy.all_classes()
        },
        "label_aliases": taxonomy.label_aliases(),
        "rules": packed,
    }
    return pack, notes


def render_rulepack(rules: Iterable[SigmaRule]) -> tuple[str, list[str]]:
    """Serialize the pack. Keys sorted so the committed file diffs cleanly."""
    pack, notes = compile_rulepack(rules)
    return json.dumps(pack, indent=2, sort_keys=True) + "\n", notes
