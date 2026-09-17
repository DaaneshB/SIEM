"""Threshold (rate-based) rules.

`brute_force` has been flagged `experimental` since Week 3 because it matches
client libraries -- `SSH-2.0-libssh`, `hydra` -- rather than behaviour. A
request from libssh is not an attack; eight hundred of them in a minute is.

A threshold rule is a genuinely different kind of rule, and it is modelled as
one rather than as an extra field on keyword rules:

  * it fires on an **aggregate**, not on a line;
  * it can only run where state lives, so it never compiles to a stateless
    matcher (the IPS's Aho-Corasick automaton cannot express it);
  * it produces one finding for a group of events, not one per event.

Putting a `threshold:` field on the existing 11 keyword rules would have added
a field that can never work in 9 of them -- exactly the kind of
looks-configured-does-nothing state this project keeps refusing.

This is the shape Sigma's own correlation extension takes. Converging on that
spec is on the roadmap; the format here is deliberately close to it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional

from soc_core import taxonomy
from soc_core.detect.sigma import SigmaRule
from soc_core.ocsf.base import event_uid
from soc_core.ocsf.constants import ActionId, DispositionId
from soc_core.ocsf.detection_finding import build_detection_finding

#: Fields a threshold can group by. Restricted on purpose: these are the
#: indexed columns, so a threshold query stays a single indexed scan.
GROUPABLE_FIELDS = frozenset({"src_ip", "attack_class", "technique_uid", "source"})


@dataclass(frozen=True)
class ThresholdSpec:
    """Parsed `x-soc-platform.threshold` block."""

    field: str
    count: int
    window_seconds: int
    scope: dict[str, Any]

    @classmethod
    def from_rule(cls, rule: SigmaRule) -> Optional["ThresholdSpec"]:
        raw = rule.custom.get("threshold")
        if not raw:
            return None
        field = str(raw.get("field", "src_ip"))
        if field not in GROUPABLE_FIELDS:
            raise ValueError(
                f"{rule.title}: threshold field {field!r} is not groupable "
                f"(allowed: {sorted(GROUPABLE_FIELDS)})"
            )
        return cls(
            field=field,
            count=int(raw.get("count", 5)),
            window_seconds=int(raw.get("window_seconds", 60)),
            scope=dict(raw.get("scope", {}) or {}),
        )


@dataclass
class ThresholdHit:
    """One breach: a group that crossed the count inside the window."""

    rule_title: str
    rule_id: str
    attack_class: str
    field: str
    value: str
    count: int
    window_seconds: int
    first_ms: int
    last_ms: int

    @property
    def rate_per_minute(self) -> float:
        span = max((self.last_ms - self.first_ms) / 1000, 1.0)
        return round(self.count * 60 / span, 1)


def is_threshold_rule(rule: SigmaRule) -> bool:
    return rule.custom.get("kind") == "threshold"


def evaluate_threshold(store: Any, rule: SigmaRule) -> list[ThresholdHit]:
    """Find every group that breached this rule's threshold.

    Implemented as a sliding window over *event time*, not wall clock: a
    backfill of yesterday's logs must produce the same answer as watching them
    live, or a detection would depend on when you happened to run it.

    The window slides per candidate group rather than using fixed buckets.
    Fixed buckets are cheaper and wrong at the edges -- 7 events at :59 and 7
    at :01 is 14 in a minute, and a bucketed count sees two quiet minutes.
    """
    spec = ThresholdSpec.from_rule(rule)
    if spec is None:
        return []

    filters: dict[str, Any] = {}
    scope = dict(spec.scope)
    if "attack_class" in scope:
        filters["attack_class"] = scope.pop("attack_class")
    if "source" in scope:
        filters["source"] = scope.pop("source")
    if scope:
        raise ValueError(f"{rule.title}: unsupported threshold scope keys {sorted(scope)}")

    rows = store.threshold_candidates(field=spec.field, **filters)

    hits: list[ThresholdHit] = []
    window_ms = spec.window_seconds * 1000
    for value, times in rows.items():
        times.sort()
        # Two pointers over a sorted timestamp list: O(n) per group.
        left = 0
        best: Optional[tuple[int, int, int]] = None
        for right, t in enumerate(times):
            while t - times[left] > window_ms:
                left += 1
            size = right - left + 1
            if size >= spec.count and (best is None or size > best[0]):
                best = (size, times[left], t)
        if best is not None:
            hits.append(ThresholdHit(
                rule_title=rule.title,
                rule_id=rule.id,
                attack_class=rule.attack_class,
                field=spec.field,
                value=value,
                count=best[0],
                window_seconds=spec.window_seconds,
                first_ms=best[1],
                last_ms=best[2],
            ))
    return sorted(hits, key=lambda h: -h.count)


def hit_to_finding(hit: ThresholdHit) -> dict[str, Any]:
    """Render a breach as an OCSF Detection Finding.

    One finding for the whole group, not one per contributing event. The
    contributing count lives in the finding, so the alert says "43 attempts
    from this IP in 60s" rather than arriving 43 times -- which is the
    difference between a signal and an outage.
    """
    attack = taxonomy.get(hit.attack_class)
    title = (
        f"{hit.rule_title}: {hit.count} events from {hit.value} "
        f"in {hit.window_seconds}s"
    )
    event = build_detection_finding(
        time_ms=hit.last_ms,
        finding_uid=event_uid(
            "threshold", f"{hit.rule_id}|{hit.value}|{hit.first_ms}", hit.last_ms
        ),
        title=title,
        attack=attack,
        src_ip=hit.value if hit.field == "src_ip" else None,
        rule_name=hit.rule_title,
        blocked=False,
        source="correlation",
        message=title,
    )
    # Correlation observed an aggregate; it did not act on anything.
    event["action_id"] = int(ActionId.OBSERVED)
    event["action"] = "Observed"
    event["disposition_id"] = int(DispositionId.UNKNOWN)
    event["disposition"] = "Unknown"
    event["start_time"] = hit.first_ms
    event["end_time"] = hit.last_ms
    event["count"] = hit.count
    event["finding_info"]["analytic"]["type"] = "Rule"
    event["finding_info"]["analytic"]["algorithm"] = (
        f"sliding window: {hit.count} >= threshold over {hit.window_seconds}s"
    )
    event.setdefault("enrichments", []).append({
        "name": "threshold",
        "provider": "soc_core.detect.threshold",
        "value": str(hit.count),
        "data": {
            "field": hit.field,
            "value": hit.value,
            "window_seconds": hit.window_seconds,
            "rate_per_minute": hit.rate_per_minute,
        },
    })
    event["metadata"]["uid"] = event["finding_info"]["uid"]
    return event


def run_thresholds(store: Any, rules: Iterable[SigmaRule]) -> list[ThresholdHit]:
    hits: list[ThresholdHit] = []
    for rule in rules:
        if is_threshold_rule(rule):
            hits.extend(evaluate_threshold(store, rule))
    return hits
