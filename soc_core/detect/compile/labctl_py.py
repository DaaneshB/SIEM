"""Compile Sigma rules to DaaneshB/CLI_lab's signature table.

Emits a generated Python module that mirrors the shape
`labctl/telemetry.py` already uses:

    SIGNATURES: list[tuple[str, tuple[str, ...]]]
    REGEX_SIGNATURES: list[tuple[str, tuple[str, ...]]]   # Python `re`, case-sensitive
    SCANNER_UAS: tuple[str, ...]
    ATTACK_CLASSES: dict[str, str]      # label -> soc_core taxonomy uid

`ATTACK_CLASSES` is new and is the reason this is worth generating rather than
hand-maintaining: labctl's classifier previously returned free-text labels
that the SIEM had to alias back. Now the label and its taxonomy class come
from the same source that produced the IPS's patterns.

The generated module has **no imports** and no dependency on `soc_core`.
labctl must keep running standalone; a generated file that pulls in the SIEM
would break that.
"""
from __future__ import annotations

import re
from typing import Iterable, Optional

from soc_core.detect.sigma import SigmaRule

#: Prefix on a note for a rule that names this target and could not be
#: compiled for it. `soc-sigma compile` fails on these (see detect/cli.py).
GAP = "UNSUPPORTED: "

_OR_CONDITION = re.compile(r"^\s*\w+(\s+or\s+\w+)*\s*$")

HEADER = '''"""Generated from soc-platform Sigma rules. DO NOT EDIT BY HAND.

Regenerate with:

    soc-sigma compile --target labctl --out labctl/generated_signatures.py

Source of truth: soc-platform/rules/*.yml
Generated for {count} rules covering {classes} attack classes.

No imports by design: labctl must run standalone, with no dependency on
soc_core or on Sigma.
"""
'''


def _ua_patterns(rule: SigmaRule) -> list[str]:
    """User-agent substrings from a field-bound `c-useragent|contains`."""
    out: list[str] = []
    for selection in rule.detection.values():
        if not isinstance(selection, dict):
            continue
        for key, value in selection.items():
            if key.split("|")[0] == "c-useragent":
                out.extend(str(v) for v in (value if isinstance(value, list) else [value]))
    return out


def _regex_patterns(rule: SigmaRule) -> Optional[list[str]]:
    """The patterns of a rule made only of `raw_data|re` selections joined by
    `or`, or None if the rule has any other shape.

    These used to be skipped ("nothing labctl's substring matcher can
    express"), with exit 0, so remote file inclusion and leaked AWS keys
    never reached the sensor the rules name. labctl is Python and can run
    the regex itself.
    """
    condition = rule.condition
    if not isinstance(condition, str) or not _OR_CONDITION.match(condition):
        return None
    names = [n for n in condition.split() if n != "or"]
    patterns: list[str] = []
    for name in names:
        selection = rule.detection.get(name)
        if not isinstance(selection, dict) or len(selection) != 1:
            return None
        (key, value), = selection.items()
        if key != "raw_data|re":
            return None
        patterns.extend(str(v) for v in (value if isinstance(value, list) else [value]))
    for pattern in patterns:
        re.compile(pattern)  # a broken pattern fails the compile, not labctl
    return patterns or None


def compile_labctl(rules: Iterable[SigmaRule]) -> tuple[dict, list[str]]:
    """Return (table dict, skipped-rule notes)."""
    signatures: list[tuple[str, tuple[str, ...]]] = []
    regex_signatures: list[tuple[str, tuple[str, ...]]] = []
    scanner_uas: list[str] = []
    attack_classes: dict[str, str] = {}
    skipped: list[str] = []
    notes_threshold: list[str] = []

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
        if "labctl" not in rule.compiles_to:
            skipped.append(f"{rule.title}: excluded by x-soc-platform.targets")
            continue

        attack_classes[rule.title] = rule.attack_class

        if rule.is_keyword_rule:
            # Lower-cased: labctl matches case-insensitively by casefolding the
            # haystack, so the needles must already be folded or a mixed-case
            # pattern can never match.
            signatures.append((rule.title, tuple(k.casefold() for k in rule.keywords)))
            continue

        uas = _ua_patterns(rule)
        if uas:
            scanner_uas.extend(ua.casefold() for ua in uas)
            continue

        regexes = _regex_patterns(rule)
        if regexes:
            regex_signatures.append((rule.title, tuple(regexes)))
            continue

        skipped.append(
            f"{GAP}{rule.title}: no keywords, no c-useragent selection and no "
            f"raw_data|re selections; nothing labctl's matcher can express"
        )

    return {
        "signatures": signatures,
        "regex_signatures": regex_signatures,
        "scanner_uas": sorted(set(scanner_uas)),
        "attack_classes": attack_classes,
    }, skipped + notes_threshold


def render_labctl_py(rules: Iterable[SigmaRule]) -> tuple[str, list[str]]:
    rules = list(rules)
    table, skipped = compile_labctl(rules)

    # Only labctl's own, or adding a rule for another sensor makes this stale.
    ours = [r for r in rules if "labctl" in r.compiles_to]
    lines = [HEADER.format(
        count=len(ours),
        classes=len({r.attack_class for r in ours}),
    )]
    lines.append("\nSIGNATURES: list[tuple[str, tuple[str, ...]]] = [")
    for label, patterns in table["signatures"]:
        lines.append(f"    ({label!r}, (")
        for pattern in patterns:
            lines.append(f"        {pattern!r},")
        lines.append("    )),")
    lines.append("]\n")

    lines.append("#: Python `re` patterns, case-sensitive, searched over the raw")
    lines.append("#: and once-decoded request. Checked after SIGNATURES.")
    lines.append("REGEX_SIGNATURES: list[tuple[str, tuple[str, ...]]] = [")
    for label, patterns in table["regex_signatures"]:
        lines.append(f"    ({label!r}, (")
        for pattern in patterns:
            lines.append(f"        {pattern!r},")
        lines.append("    )),")
    lines.append("]\n")

    lines.append("SCANNER_UAS: tuple[str, ...] = (")
    for ua in table["scanner_uas"]:
        lines.append(f"    {ua!r},")
    lines.append(")\n")

    lines.append("#: Classifier label -> soc_core taxonomy class uid.")
    lines.append("ATTACK_CLASSES: dict[str, str] = {")
    for label, uid in sorted(table["attack_classes"].items()):
        lines.append(f"    {label!r}: {uid!r},")
    lines.append("}")
    return "\n".join(lines) + "\n", skipped
