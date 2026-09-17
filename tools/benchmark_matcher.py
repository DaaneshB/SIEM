#!/usr/bin/env python3
"""The Python half of the throughput comparison.

`socd/benches/matcher.rs` is the Rust half, and both read the same corpus so
the numbers compare two implementations rather than two workloads. Without
this, "rewrote it in Rust for performance" is an assertion.

    python tools/benchmark_matcher.py
    cd socd && cargo bench

Reports lines/second through the production classifier -- the same code path
the collector uses, not a synthetic micro-benchmark. A benchmark of a
test-only path measures nothing anyone will run.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_core.detect import load_rules                      # noqa: E402
from soc_core.detect.evaluate import matches, normalize_request  # noqa: E402
from soc_core.mappers import labctl                          # noqa: E402


def load_corpus(paths: list[Path]) -> list[str]:
    lines: list[str] = []
    for path in paths:
        if path.exists():
            lines.extend(
                line.rstrip("\n")
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            )
    if not lines:
        raise SystemExit(
            "no corpus found -- generate one with "
            "tools/benign_traffic_generator.py --out samples/benign.log"
        )
    return lines


def bench(fn, lines: list[str], repeats: int) -> dict:
    timings: list[float] = []
    hits = 0
    for _ in range(repeats):
        start = time.perf_counter()
        hits = fn(lines)
        timings.append(time.perf_counter() - start)
    best = min(timings)
    return {
        "lines": len(lines),
        "repeats": repeats,
        "best_seconds": round(best, 4),
        "median_seconds": round(statistics.median(timings), 4),
        "lines_per_second": int(len(lines) / best),
        "hits": hits,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repeats", type=int, default=5,
                        help="best-of, to reduce scheduler noise")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    corpus = load_corpus([
        ROOT / "samples" / "benign.log",
        ROOT / "samples" / "access.log",
    ])
    rules = load_rules()

    def classify_all(lines: list[str]) -> int:
        """Full production path: parse the access line, then classify."""
        hits = 0
        for line in lines:
            parsed = labctl.parse_line(line)
            if parsed is not None and labctl.classify(parsed):
                hits += 1
        return hits

    def match_only(lines: list[str]) -> int:
        """Matching alone, excluding access-log parsing, so the Rust
        `match_lines` benchmark has a like-for-like counterpart."""
        hits = 0
        for line in lines:
            synthetic = {"raw_data": line, "http_request": {"url": {"path": line}}}
            hits += sum(1 for rule in rules if matches(rule, synthetic))
        return hits

    def normalize_only(lines: list[str]) -> int:
        for line in lines:
            normalize_request(line)
        return 0

    report = {
        "implementation": "python",
        "rules": len(rules),
        "patterns": sum(len(r.keywords) for r in rules),
        "parse_and_classify": bench(classify_all, corpus, args.repeats),
        "match_only": bench(match_only, corpus, args.repeats),
        "normalize_only": bench(normalize_only, corpus, args.repeats),
    }

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"python -- {report['rules']} rules, {report['patterns']} patterns, "
          f"{len(corpus)} lines, best of {args.repeats}\n")
    for name in ("parse_and_classify", "match_only", "normalize_only"):
        row = report[name]
        print(f"  {name:<22} {row['lines_per_second']:>10,} lines/s   "
              f"({row['best_seconds']:.3f}s, {row['hits']} hits)")
    print("\nRun `cd socd && cargo bench` for the Rust numbers on the same corpus.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
