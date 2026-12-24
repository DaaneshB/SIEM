"""Sigma rule model, loader and validator.

Implements the subset of the Sigma specification this project actually uses,
and rejects everything else loudly. A partial implementation that silently
ignores an unsupported construct is how a rule ends up in production doing
nothing -- the worst outcome in detection engineering, because the dashboard
looks healthy.

Supported:
  * `detection` with named selections and an unbound `keywords` list
  * field modifiers: contains, startswith, endswith, all, re, cased
  * conditions: `<name>`, `a and b`, `a or b`, `not a`, `1 of them`,
    `all of them`, `1 of selection*`, parentheses
  * `logsource` category/product/service
  * `tags` (ATT&CK)
  * the custom `x-soc-platform` block (attack class, ports, legacy names,
    test vectors)

Deliberately unsupported, and rejected rather than ignored: `near`
aggregations, `count()` correlations, `|base64offset`, `|utf16`, and the
Sigma correlation extension. None are needed here, and pretending to support
them would be a lie the compiler can't catch.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

try:
    import yaml
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "soc_core.detect requires PyYAML. Sigma is defined as YAML; a YAML "
        "parser is not optional. `pip install soc-core[detect]`"
    ) from exc

def _default_rules_dir() -> Path:
    """Where the rule set lives: $SOC_RULES_DIR, else the copy packaged into
    soc_core/rules by setup.py, else the repository's rules/.

    This used to be the repository path alone. In an installed wheel or the
    container that directory does not exist, `rglob` on a missing directory
    returns nothing without an error, and the labctl/honeypot mappers then
    classified every request as benign: detection was off and nothing said
    so. `load_rules` now refuses an empty set, and the build ships the rules.
    """
    env = os.environ.get("SOC_RULES_DIR")
    if env:
        return Path(env)
    here = Path(__file__).resolve()
    packaged = here.parents[1] / "rules"
    if packaged.is_dir():
        return packaged
    return here.parents[2] / "rules"


RULES_DIR = _default_rules_dir()

#: Field modifiers this implementation understands.
SUPPORTED_MODIFIERS = frozenset({"contains", "startswith", "endswith", "all", "re", "cased"})

#: Sigma constructs that exist but are not implemented here. Listed explicitly
#: so the validator can say "not supported" rather than "unknown".
REJECTED_MODIFIERS = frozenset({
    "base64", "base64offset", "utf16", "utf16le", "utf16be", "wide",
    "near", "expand", "cidr", "gt", "gte", "lt", "lte",
})

CUSTOM_BLOCK = "x-soc-platform"


class SigmaError(ValueError):
    """A rule is malformed, or uses a construct this implementation rejects."""


@dataclass
class SigmaRule:
    """One parsed Sigma rule plus this project's custom metadata."""

    id: str
    title: str
    path: Optional[Path]
    description: str
    level: str
    status: str
    tags: list[str]
    logsource: dict[str, str]
    detection: dict[str, Any]
    condition: str
    falsepositives: list[str]
    references: list[str]
    custom: dict[str, Any] = field(default_factory=dict)

    # -- custom metadata accessors -----------------------------------------

    @property
    def attack_class(self) -> str:
        return self.custom.get("attack_class", "unclassified")

    @property
    def ports(self) -> list[int]:
        return list(self.custom.get("ports", []))

    @property
    def legacy_rule_names(self) -> dict[str, str]:
        """Pattern -> the rule name the IPS used before consolidation.

        Preserved so `Configurations/rules.json` compiles back to the exact
        names Week 1's taxonomy aliases key off, and so every historical
        ips_events.log line still resolves after the migration.
        """
        return dict(self.custom.get("legacy_rule_names", {}))

    @property
    def pattern_actions(self) -> dict[str, str]:
        """Keyword -> what the IPS may do on it, where that differs from the
        rest of the rule."""
        return dict(self.custom.get("pattern_actions") or {})

    @property
    def tests(self) -> dict[str, list[str]]:
        raw = self.custom.get("tests", {}) or {}
        return {
            "positive": list(raw.get("positive", [])),
            "negative": list(raw.get("negative", [])),
        }

    # -- derived -----------------------------------------------------------

    @property
    def technique_uid(self) -> Optional[str]:
        """The ATT&CK technique id from `tags`, e.g. attack.t1190 -> T1190."""
        for tag in self.tags:
            lowered = tag.lower()
            if lowered.startswith("attack.t") and not lowered.startswith("attack.ta"):
                return lowered.split(".", 1)[1].upper().replace("_", ".")
        return None

    @property
    def tactic_uid(self) -> Optional[str]:
        for tag in self.tags:
            lowered = tag.lower()
            if lowered.startswith("attack.ta") and lowered[9:].isdigit():
                return lowered.split(".", 1)[1].upper()
        return None

    @property
    def keywords(self) -> list[str]:
        """The unbound keyword list, if this rule has one.

        Keyword rules are the ones that compile to *both* sensors: both do a
        substring search over request text, which is genuinely the same
        operation on both sides.
        """
        kw = self.detection.get("keywords")
        if kw is None:
            return []
        return [str(k) for k in kw]

    @property
    def is_keyword_rule(self) -> bool:
        return bool(self.keywords)

    @property
    def compiles_to(self) -> list[str]:
        # Present-but-empty means "no sensor": an aggregate-only rule that
        # runs in the store. Only an absent key falls back to the default.
        if "targets" in self.custom:
            return list(self.custom.get("targets") or [])
        return ["ips", "labctl"] if self.is_keyword_rule else ["labctl"]


def _require(data: dict[str, Any], key: str, source: str) -> Any:
    if key not in data:
        raise SigmaError(f"{source}: missing required key '{key}'")
    return data[key]


def parse_rule(data: dict[str, Any], path: Optional[Path] = None) -> SigmaRule:
    """Build a SigmaRule from parsed YAML, validating as we go."""
    source = str(path) if path else data.get("title", "<inline>")

    detection = _require(data, "detection", source)
    if not isinstance(detection, dict):
        raise SigmaError(f"{source}: 'detection' must be a mapping")
    if "condition" not in detection:
        raise SigmaError(f"{source}: detection is missing 'condition'")

    condition = detection["condition"]
    if not isinstance(condition, str):
        raise SigmaError(
            f"{source}: list conditions are not supported -- write one "
            f"condition string, or split the rule"
        )

    selections = {k: v for k, v in detection.items() if k != "condition"}
    if not selections:
        raise SigmaError(f"{source}: detection has a condition but no selections")

    for sel_name, sel in selections.items():
        _validate_selection(sel, f"{source}:{sel_name}")

    rule = SigmaRule(
        id=str(_require(data, "id", source)),
        title=str(_require(data, "title", source)),
        path=path,
        description=str(data.get("description", "")),
        level=str(data.get("level", "medium")),
        status=str(data.get("status", "experimental")),
        tags=[str(t) for t in data.get("tags", [])],
        logsource=dict(data.get("logsource", {}) or {}),
        detection=selections,
        condition=condition,
        falsepositives=[str(f) for f in data.get("falsepositives", [])],
        references=[str(r) for r in data.get("references", [])],
        custom=dict(data.get(CUSTOM_BLOCK, {}) or {}),
    )

    # Referenced selections must exist, or the rule silently never fires.
    for name in _condition_identifiers(condition):
        if name in {"them", "all", "1", "of", "and", "or", "not"}:
            continue
        if name.endswith("*"):
            prefix = name[:-1]
            if not any(s.startswith(prefix) for s in selections):
                raise SigmaError(f"{source}: condition references '{name}', nothing matches")
        elif name not in selections:
            raise SigmaError(
                f"{source}: condition references undefined selection '{name}' "
                f"(defined: {sorted(selections)})"
            )
    return rule


def _validate_selection(selection: Any, source: str) -> None:
    if isinstance(selection, list):
        # An unbound keyword list, or a list of maps (OR of selections).
        for item in selection:
            if isinstance(item, dict):
                _validate_selection(item, source)
        return
    if not isinstance(selection, dict):
        raise SigmaError(f"{source}: selection must be a mapping or a list")

    for key in selection:
        parts = str(key).split("|")
        for modifier in parts[1:]:
            if modifier in REJECTED_MODIFIERS:
                raise SigmaError(
                    f"{source}: modifier '|{modifier}' is a real Sigma modifier "
                    f"that this implementation does not support. Rejected rather "
                    f"than ignored -- a rule that silently never fires is worse "
                    f"than one that fails to load."
                )
            if modifier not in SUPPORTED_MODIFIERS:
                raise SigmaError(f"{source}: unknown modifier '|{modifier}' on '{key}'")


_IDENT_RE = re.compile(r"[A-Za-z_][\w]*\*?")


def _condition_identifiers(condition: str) -> list[str]:
    return _IDENT_RE.findall(condition)


def load_rule(path: Path) -> SigmaRule:
    with open(path, "r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise SigmaError(f"{path}: file does not contain a YAML mapping")
    return parse_rule(data, path=path)


def load_rules(directory: Optional[Path] = None) -> list[SigmaRule]:
    """Load every rule under a directory, sorted by id for stable output.

    Stable ordering matters: the compiled artefacts are committed files, and a
    compiler whose output reorders between runs produces noise diffs that hide
    real changes.
    """
    directory = Path(directory) if directory else RULES_DIR
    if not directory.is_dir():
        raise SigmaError(f"rules directory {directory} does not exist")
    rules = [load_rule(p) for p in sorted(directory.rglob("*.yml"))]
    if not rules:
        # An empty rule set is a broken install, not a quiet day: every
        # request would classify as benign.
        raise SigmaError(f"no Sigma rules (*.yml) under {directory}")

    seen: dict[str, Path] = {}
    for rule in rules:
        if rule.id in seen:
            raise SigmaError(
                f"duplicate rule id {rule.id}: {rule.path} and {seen[rule.id]}"
            )
        seen[rule.id] = rule.path  # type: ignore[assignment]
    return sorted(rules, key=lambda r: r.id)


def iter_rule_files(directory: Optional[Path] = None) -> Iterator[Path]:
    directory = Path(directory) if directory else RULES_DIR
    yield from sorted(directory.rglob("*.yml"))
