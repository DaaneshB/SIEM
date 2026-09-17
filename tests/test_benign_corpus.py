"""Precision tests against the benign corpus.

Week 3 measured recall and nothing else, because both traffic simulators only
generate attacks. Six of nine realistic benign requests were false positives
and nobody had noticed. These tests are the standing guard against that.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from soc_core.mappers import labctl

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "samples" / "benign.log"
GENERATOR = ROOT / "tools" / "benign_traffic_generator.py"

#: Budget, not an aspiration. At 2000 requests one hit is 0.05%, so this is
#: "zero, with room for one borderline line before CI complains".
MAX_FALSE_POSITIVE_RATE = 0.5


def _classify_corpus(path: Path) -> tuple[int, list[tuple[str, str]]]:
    total = 0
    hits: list[tuple[str, str]] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            parsed = labctl.parse_line(line)
            if parsed is None:
                continue
            total += 1
            label = labctl.classify(parsed)
            if label:
                hits.append((label, line.rstrip("\n")))
    return total, hits


def test_corpus_exists_and_is_substantial():
    assert CORPUS.exists(), "run tools/benign_traffic_generator.py --out samples/benign.log"
    total, _ = _classify_corpus(CORPUS)
    assert total >= 1000, f"only {total} parseable requests; too small to mean anything"


def test_false_positive_rate_is_within_budget():
    total, hits = _classify_corpus(CORPUS)
    rate = len(hits) / total * 100
    detail = "\n".join(f"  {label}: {line[:110]}" for label, line in hits[:10])
    assert rate <= MAX_FALSE_POSITIVE_RATE, (
        f"{len(hits)}/{total} = {rate:.2f}% false positives\n{detail}"
    )


def test_every_line_in_the_corpus_parses():
    """A corpus line the mapper cannot parse is not testing anything, and would
    quietly shrink the denominator of the false-positive rate."""
    unparsed = []
    with open(CORPUS, "r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if line.strip() and labctl.parse_line(line) is None:
                unparsed.append(number)
    assert not unparsed, f"lines that failed to parse: {unparsed[:10]}"


def test_the_corpus_is_actually_adversarial():
    """The rate is only meaningful because the corpus attacks the rules while
    staying benign. If these traps ever disappear, a 0% score stops being
    evidence of anything."""
    text = CORPUS.read_text(encoding="utf-8").casefold()
    traps = {
        "union-adjacent word": "union",
        "select-adjacent word": "select",
        "absolute URL in a query param": "=https://",
        "password parameter": "password",
        "system( reference": "system-function",
        "onload reference": "onload",
        "apostrophe in a search term": "o'brien",
        "percent-encoding": "%20",
        "single relative segment": "/../",
    }
    missing = [name for name, needle in traps.items() if needle not in text]
    assert not missing, f"corpus lost its traps: {missing}"


def test_generator_is_reproducible():
    """A fixed seed by default, so a false-positive rate is comparable between
    runs. A corpus that changes every run makes the metric meaningless."""
    first = subprocess.run(
        [sys.executable, str(GENERATOR), "--count", "200"],
        capture_output=True, text=True, check=True, cwd=ROOT,
    ).stdout
    second = subprocess.run(
        [sys.executable, str(GENERATOR), "--count", "200"],
        capture_output=True, text=True, check=True, cwd=ROOT,
    ).stdout
    assert first == second


def test_single_relative_segment_is_not_traversal():
    """The specific finding the corpus produced: `/assets/../assets/app.js`
    appeared 21 times in 2000 benign requests and tripped the bare `../`
    pattern inherited from rules.json."""
    line = ('192.0.2.1 - - [17/Sep/2026:09:00:00 +0000] '
            '"GET /assets/../assets/app.js HTTP/1.1" 200 1 "-" "Mozilla/5.0"')
    assert labctl.classify(labctl.parse_line(line)) is None


def test_two_relative_segments_still_is_traversal():
    """Tightening must not have cost the real detection."""
    line = ('192.0.2.1 - - [17/Sep/2026:09:00:00 +0000] '
            '"GET /ftp/../../../../etc/hosts HTTP/1.1" 404 1 "-" "Mozilla/5.0"')
    assert labctl.classify(labctl.parse_line(line)) is not None


@pytest.mark.parametrize("path", [
    "/api/credit-unions?state=CA",
    "/church/communion-times",
    "/docs/php/system-function-reference",
    "/blog/how-to-use-onload-events",
    "/oauth/authorize?client_id=a&redirect_uri=https://app.example.com/callback",
    "/search?q=o'brien",
    "/password/reset/confirm?token=t123",
    "/docs/guides/select-a-plan",
    "/assets/../assets/app.js",
])
def test_known_traps_are_benign(path):
    line = (f'192.0.2.1 - - [17/Sep/2026:09:00:00 +0000] '
            f'"GET {path} HTTP/1.1" 200 512 "-" "Mozilla/5.0"')
    assert labctl.classify(labctl.parse_line(line)) is None, path
