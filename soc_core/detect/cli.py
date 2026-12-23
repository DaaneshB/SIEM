"""soc-sigma -- manage the rule set.

    soc-sigma validate                          structure, ATT&CK tags, taxonomy agreement
    soc-sigma test                              run every rule against its own vectors
    soc-sigma coverage                          rules and patterns per class / technique
    soc-sigma compile --target ips              emit Configurations/rules.json
    soc-sigma compile --target labctl --out ... emit the generated signature module
    soc-sigma backtest --db soc_events.db       run the rule set over stored events

Exit codes are meaningful: non-zero on any validation problem or test failure,
so this drops straight into CI.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from soc_core.detect.compile.ips_json import render_ips_json
from soc_core.detect.compile.labctl_py import render_labctl_py
from soc_core.detect.compile.rulepack import render_rulepack
from soc_core.detect.evaluate import matches
from soc_core.detect.sigma import RULES_DIR, SigmaError, load_rules
from soc_core.detect.threshold import hit_to_finding, is_threshold_rule, run_thresholds
from soc_core.detect.validate import coverage, cross_check, run_tests, validate_rules
from soc_core.version import __version__

GREEN, RED, YELLOW, DIM, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"


def _load(args: argparse.Namespace):
    try:
        return load_rules(Path(args.rules) if args.rules else RULES_DIR)
    except SigmaError as exc:
        print(f"{RED}rule set failed to load:{RESET} {exc}", file=sys.stderr)
        raise SystemExit(2)


def cmd_validate(args: argparse.Namespace) -> int:
    rules = _load(args)
    problems = validate_rules(rules)
    crossed = cross_check(rules) if not args.no_cross else []

    print(f"loaded {len(rules)} rules from {args.rules or RULES_DIR}")
    for problem in problems + crossed:
        print(f"  {RED}✗{RESET} {problem}")

    total = len(problems) + len(crossed)
    if total:
        print(f"\n{RED}{total} problem(s){RESET}")
        return 1
    print(f"{GREEN}✓ all rules valid{RESET}")
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    rules = _load(args)
    results = run_tests(rules)

    failures = 0
    for result in results:
        mark = f"{GREEN}✓{RESET}" if result.ok else f"{RED}✗{RESET}"
        print(f"  {mark} {result.rule:<40} "
              f"{result.positives_passed} pos, {result.negatives_passed} neg")
        for vector in result.positives_failed:
            failures += 1
            print(f"      {RED}missed{RESET}  {vector}")
        for vector in result.negatives_failed:
            failures += 1
            print(f"      {RED}false positive{RESET}  {vector}")

    positives = sum(r.positives_passed for r in results)
    negatives = sum(r.negatives_passed for r in results)
    print(f"\n{len(rules)} rules, {positives} positive and {negatives} negative "
          f"vectors, {failures} failure(s)")
    return 1 if failures else 0


def cmd_coverage(args: argparse.Namespace) -> int:
    rules = _load(args)
    report = coverage(rules)

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"{report['rules']} rules, {report['patterns']} patterns, "
          f"{len(report['legacy_names'])} legacy IPS rule names preserved\n")

    print("by attack class")
    for cls, titles in sorted(report["by_class"].items()):
        print(f"  {cls:<20} {len(titles)} rule(s)")

    print("\nby ATT&CK technique")
    for technique, titles in sorted(report["by_technique"].items()):
        print(f"  {technique:<12} {len(titles)} rule(s)  {DIM}{', '.join(titles)}{RESET}")

    if report["uncovered_classes"]:
        print(f"\n{YELLOW}taxonomy classes with no rule:{RESET} "
              f"{', '.join(report['uncovered_classes'])}")
    if report["uncovered_techniques"]:
        print(f"{YELLOW}techniques with no rule:{RESET} "
              f"{', '.join(report['uncovered_techniques'])}")
    if not report["uncovered_classes"] and not report["uncovered_techniques"]:
        print(f"\n{GREEN}✓ every taxonomy class and technique has a rule{RESET}")
    return 0


def cmd_compile(args: argparse.Namespace) -> int:
    rules = _load(args)

    if args.target == "ips":
        rendered, skipped = render_ips_json(rules)
        summary = f"{len(json.loads(rendered))} rules.json entries"
    elif args.target == "socd":
        rendered, skipped = render_rulepack(rules)
        pack = json.loads(rendered)
        summary = (f"v{pack['version']} rule pack, {len(pack['rules'])} rules, "
                   f"{sum(len(r['keywords']) for r in pack['rules'])} keywords")
    else:
        rendered, skipped = render_labctl_py(rules)
        summary = f"{len(rendered.splitlines())} lines"

    for note in skipped:
        # Never silent. A compiler that quietly discards a rule leaves a
        # signature that exists in source, is absent in production, and looks
        # fine on every dashboard.
        print(f"  {YELLOW}skipped{RESET} {note}", file=sys.stderr)

    # Printing was not enough: the skip went by in yellow, the exit code was
    # 0, and CI stayed green while remote file inclusion and AWS-key rules
    # never reached the sensor they named. A rule that targets this sensor
    # and cannot be compiled for it is now a failure.
    gaps = [n for n in skipped if n.startswith("UNSUPPORTED: ")]
    if gaps and not getattr(args, "allow_unsupported", False):
        print(f"{RED}error:{RESET} {len(gaps)} rule(s) target {args.target} but "
              f"could not be compiled for it. Fix the rule, implement the "
              f"construct, record an accepted gap in "
              f"x-soc-platform.sensor_gaps, or pass --allow-unsupported.",
              file=sys.stderr)
        return 1

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        previous = out.read_text(encoding="utf-8") if out.exists() else None
        if previous == rendered:
            print(f"{DIM}unchanged{RESET} {out} ({summary})", file=sys.stderr)
            return 0
        out.write_text(rendered, encoding="utf-8")
        verb = "updated" if previous is not None else "created"
        print(f"{GREEN}{verb}{RESET} {out} ({summary})", file=sys.stderr)
        return 0

    print(rendered)
    return 0


def cmd_backtest(args: argparse.Namespace) -> int:
    """Run the rule set over stored OCSF events.

    Answers the question the per-rule vectors cannot: does this rule fire on
    anything that actually happened? A rule that passes its own tests and
    never fires on real traffic is either too narrow or guarding something
    nobody has attempted.
    """
    from soc_core.store import EventStore

    rules = _load(args)
    with EventStore(args.db) as store:
        events = store.query(limit=args.limit)

    hits: dict[str, int] = {r.title: 0 for r in rules}
    matched_events = 0
    evaluable = 0
    blind: dict[str, int] = {}

    for event in events:
        source = event.get("metadata", {}).get("log_provider", "unknown")
        if _has_matchable_content(event):
            evaluable += 1
        else:
            blind[source] = blind.get(source, 0) + 1

        fired = [r.title for r in rules if matches(r, event)]
        if fired:
            matched_events += 1
        for title in fired:
            hits[title] += 1

    if args.json:
        print(json.dumps({
            "events": len(events), "evaluable": evaluable,
            "blind_by_source": blind, "matched": matched_events, "hits": hits,
        }, indent=2))
        return 0

    print(f"{len(events)} events, {evaluable} carry matchable content, "
          f"{matched_events} matched by at least one rule\n")
    width = max((len(t) for t in hits), default=10)
    for title, count in sorted(hits.items(), key=lambda kv: -kv[1]):
        colour = DIM if count == 0 else ""
        print(f"  {colour}{title:<{width}}  {count}{RESET}")

    if blind:
        # Without this, a rule that had nothing to match against reads as a
        # rule that is too narrow -- and the fix you reach for is loosening a
        # pattern that was fine. The IPS's text log carries the rule name but
        # not the payload, so a payload-matching rule can never fire on an
        # event ingested that way.
        detail = ", ".join(f"{n} from {src}" for src, n in sorted(blind.items()))
        print(f"\n{YELLOW}{sum(blind.values())} event(s) carry no request path "
              f"or payload{RESET} ({detail})")
        print(f"{DIM}Those cannot match a content-based rule regardless of how "
              f"it is written. IPS findings mapped from ips_events.log lose the "
              f"payload -- adopt soc_core.emit for a backtestable corpus.{RESET}")

    silent = [t for t, c in hits.items() if c == 0]
    if silent:
        print(f"\n{YELLOW}{len(silent)} rule(s) fired on nothing:{RESET} "
              f"{', '.join(silent)}")
        print(f"{DIM}Too narrow, guarding something nobody attempted, or -- see "
              f"above -- evaluated against events with no matchable content.{RESET}")
    return 0


def _has_matchable_content(event: dict) -> bool:
    """Does this event carry anything a content-based rule could match?

    A request path, or a captured payload. An IPS Detection Finding mapped
    from the text log has neither: the line records which rule fired, not what
    it fired on.
    """
    path = ((event.get("http_request") or {}).get("url") or {}).get("path")
    if path:
        return True
    evidences = event.get("evidences") or []
    return bool(evidences and (evidences[0].get("data") or {}).get("payload"))


def cmd_thresholds(args: argparse.Namespace) -> int:
    """Evaluate rate-based rules over the store.

    Separate from `backtest` because these are a different kind of rule: they
    fire on an aggregate, they need state, and one breach is one finding
    rather than one per contributing event.
    """
    from soc_core.store import EventStore

    rules = [r for r in _load(args) if is_threshold_rule(r)]
    if not rules:
        print("no threshold rules in the rule set")
        return 0

    with EventStore(args.db) as store:
        hits = run_thresholds(store, rules)
        if args.write:
            outcomes = [store.upsert(hit_to_finding(h)) for h in hits]
            print(f"{outcomes.count('inserted')} new and "
                  f"{outcomes.count('updated')} updated correlation finding(s) "
                  f"written to {args.db}")

    if args.json:
        print(json.dumps([h.__dict__ for h in hits], indent=2))
        return 0

    print(f"{len(rules)} threshold rule(s), {len(hits)} breach(es)\n")
    for hit in hits:
        print(f"  {RED}{hit.value:<18}{RESET} {hit.count:>4} events in "
              f"{hit.window_seconds}s  ({hit.rate_per_minute}/min)  "
              f"{DIM}{hit.rule_title}{RESET}")
    if not hits:
        print(f"{DIM}Nothing crossed a threshold. For brute_force that means no "
              f"source produced 8 candidate events inside 60s.{RESET}")
    return 0


def cmd_falsepositives(args: argparse.Namespace) -> int:
    """Measure the rule set against a corpus asserted to be benign.

    Every line in the corpus is something a real site serves, so any hit is by
    definition a false positive.

    **What the number means depends entirely on which corpus you point this
    at, and the two bundled corpora mean different things.**

    `samples/benign.log` is a REGRESSION corpus. It was written alongside the
    rules, and 27 of the 54 negative vectors in `rules/*.yml` appear in it
    verbatim. It scores 0.00%, and that figure says only that previously
    fixed false positives have not come back -- which is worth knowing, and
    is not a measurement. Reporting it as one, which this docstring
    previously did, was circular: the rules were tuned until this corpus was
    clean, so of course it is clean.

    `samples/benign-holdout.log` is the MEASUREMENT corpus. Its paths were
    enumerated from documented product and protocol conventions without
    reference to any rule, so a hit on it is information. On the rule set as
    it stands it scores 3.44% -- the residue is `<script`, `javascript:` and
    `union all select` appearing in search queries and documentation titles,
    which substring matching on an unparsed request cannot separate from the
    attacks they name. Fixing that needs field-aware matching, not tuning.

    Quote the held-out figure. Quoting the regression figure as a
    false-positive rate overstates the rule set by roughly five times.
    """
    from soc_core.mappers import labctl as labctl_mapper

    rules = _load(args)
    lines = 0
    hits: dict[str, list[str]] = {}

    with open(args.corpus, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            parsed = labctl_mapper.parse_line(line)
            if parsed is None:
                continue
            lines += 1
            label = labctl_mapper.classify(parsed)
            if label:
                hits.setdefault(label, []).append(line.rstrip("\n"))

    total = sum(len(v) for v in hits.values())
    rate = (total / lines * 100) if lines else 0.0

    if args.json:
        print(json.dumps({
            "corpus": args.corpus, "requests": lines, "false_positives": total,
            "rate_percent": round(rate, 3),
            "by_rule": {k: len(v) for k, v in hits.items()},
        }, indent=2))
        return 1 if rate > args.max_rate else 0

    colour = GREEN if rate <= args.max_rate else RED
    print(f"{lines} benign requests, {total} false positive(s) -- "
          f"{colour}{rate:.2f}%{RESET} (budget {args.max_rate}%)\n")
    for label, examples in sorted(hits.items(), key=lambda kv: -len(kv[1])):
        print(f"  {RED}{len(examples):>4}{RESET}  {label}")
        for example in examples[:args.examples]:
            print(f"        {DIM}{example[:120]}{RESET}")
    if not hits:
        print(f"{GREEN}no rule fired on any benign request{RESET}")

    if rate > args.max_rate:
        print(f"\n{RED}over budget{RESET}")
        return 1
    return 0


def cmd_export_vectors(args: argparse.Namespace) -> int:
    """Export every rule's test vectors plus Python's verdict for each.

    This file is the shared input to the cross-language parity harness: socd
    reads the same vectors, and a Python test diffs the two verdicts. Exporting
    Python's answer alongside the vector means the diff is a data comparison
    rather than two test suites that have to be kept in step by hand.
    """
    from soc_core.detect.compile.rulepack import compile_rulepack
    from soc_core.detect.evaluate import match_text

    all_rules = _load(args)
    # Only the rules that actually compile into the socd pack. Regex rules
    # (AWS key shape, RFI host shape) are store-only by design and socd never
    # sees them; computing Python's verdict over the full set made the parity
    # harness demand that socd fire rules it was never given.
    pack, _ = compile_rulepack(all_rules)
    packed_ids = {entry["id"] for entry in pack["rules"]}
    rules = [r for r in all_rules if r.id in packed_ids]
    vectors = []
    for rule in rules:
        tests = rule.tests
        for polarity, expected in (("positive", True), ("negative", False)):
            for index, text in enumerate(tests[polarity]):
                fired = sorted({r.title for r in rules if match_text(r, text)})
                classes = sorted({r.attack_class for r in rules if match_text(r, text)})
                vectors.append({
                    "id": f"{rule.id}:{polarity}:{index}",
                    "owner": rule.title,
                    "polarity": polarity,
                    "text": text,
                    "expect_rule": rule.title if expected else None,
                    "expect_class": rule.attack_class if expected else None,
                    # Python's actual verdict -- what socd must reproduce.
                    "python_rules": fired,
                    "python_classes": classes,
                    "python_matched": bool(fired),
                })

    payload = {
        "rulepack_version": 1,
        "generated_from": f"{len(rules)} of {len(all_rules)} Sigma rules (socd-compiled only)",
        "vectors": vectors,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        previous = out.read_text(encoding="utf-8") if out.exists() else None
        if previous == rendered:
            print(f"{DIM}unchanged{RESET} {out} ({len(vectors)} vectors)", file=sys.stderr)
            return 0
        out.write_text(rendered, encoding="utf-8")
        print(f"{GREEN}wrote{RESET} {out} ({len(vectors)} vectors)", file=sys.stderr)
        return 0

    print(rendered)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc-sigma", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    # Compiled rule artefacts are checked into the sensors' repositories, so
    # the question "which build emitted this rules.json" gets asked -- this
    # flag is the answer. The rule pack carries its own format version
    # (`rulepack_version`), which is not this number.
    parser.add_argument("--version", action="version",
                        version=f"soc-sigma {__version__}")
    parser.add_argument("--rules", default=None, help=f"rules directory (default: {RULES_DIR})")
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate", help="structure, ATT&CK tags, taxonomy agreement")
    validate.add_argument("--no-cross", action="store_true",
                          help="skip cross-rule false-positive checking")
    validate.set_defaults(func=cmd_validate)

    test = sub.add_parser("test", help="run every rule against its own vectors")
    test.set_defaults(func=cmd_test)

    cov = sub.add_parser("coverage", help="rules and patterns per class / technique")
    cov.add_argument("--json", action="store_true")
    cov.set_defaults(func=cmd_coverage)

    comp = sub.add_parser("compile", help="emit a sensor's native rule format")
    comp.add_argument("--target", required=True, choices=["ips", "labctl", "socd"])
    comp.add_argument("--out", default=None, help="write here instead of stdout")
    comp.add_argument("--allow-unsupported", action="store_true",
                      help="exit 0 even when a rule targeting this sensor "
                           "could not be compiled for it")
    comp.set_defaults(func=cmd_compile)

    export = sub.add_parser("export-vectors",
                            help="export test vectors + Python verdicts for parity")
    export.add_argument("--out", default=None)
    export.set_defaults(func=cmd_export_vectors)

    fps = sub.add_parser("falsepositives",
                         help="measure the rule set against a benign corpus")
    fps.add_argument("--corpus", required=True, help="benign access log")
    fps.add_argument("--max-rate", type=float, default=0.5,
                     help="fail above this percentage (default 0.5)")
    fps.add_argument("--examples", type=int, default=3)
    fps.add_argument("--json", action="store_true")
    fps.set_defaults(func=cmd_falsepositives)

    thresh = sub.add_parser("thresholds", help="evaluate rate-based rules over the store")
    thresh.add_argument("--db", default="soc_events.db")
    thresh.add_argument("--write", action="store_true",
                        help="store each breach as an OCSF correlation finding")
    thresh.add_argument("--json", action="store_true")
    thresh.set_defaults(func=cmd_thresholds)

    back = sub.add_parser("backtest", help="run the rule set over stored events")
    back.add_argument("--db", default="soc_events.db")
    back.add_argument("--limit", type=int, default=5000)
    back.add_argument("--json", action="store_true")
    back.set_defaults(func=cmd_backtest)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
