"""Command line interface: lint, test, scan, coverage."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict

from .attack import technique_name
from .cases import load_cases, run_cases
from .lint import lint_collection
from .matcher import SigmaError, load_rules


def _load(args) -> list:
    rules = load_rules(args.rules)
    if not rules:
        raise SigmaError(f"no *.yml rules found under {args.rules}")
    return rules


def cmd_lint(args) -> int:
    report = lint_collection(_load(args), args.cases)
    bad = {path: problems for path, problems in report.items() if problems}
    for path, problems in bad.items():
        for problem in problems:
            print(f"{path}: {problem}")
    print(f"{len(report) - len(bad)} clean, {len(bad)} with problems")
    return 1 if bad else 0


def cmd_test(args) -> int:
    failures = total = 0
    for rule in _load(args):
        results = run_cases(rule, load_cases(rule, args.cases))
        failed = [r for r in results if not r.passed]
        total += len(results)
        failures += len(failed)
        n_match = sum(1 for r in results if r.case.should_match)
        status = "FAIL" if failed or not results else "ok"
        print(f"{status:4} {rule.name:34} {n_match} match / {len(results) - n_match} no_match")
        for r in failed:
            want = "match" if r.case.should_match else "no match"
            print(f"       expected {want}: {r.case.name}\n       selections: {r.selections}")
        if not results:
            failures += 1
            print("       no test cases")
    print(f"{total - min(failures, total)}/{total} cases passed")
    return 1 if failures else 0


def cmd_scan(args) -> int:
    rules = _load(args)
    stream = sys.stdin if args.events == "-" else open(args.events, encoding="utf-8")
    events = alerts = 0
    with stream:
        for lineno, line in enumerate(stream, 1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(f"line {lineno}: not valid JSON, skipped", file=sys.stderr)
                continue
            if not isinstance(event, dict):
                continue
            events += 1
            for rule in rules:
                if rule.matches(event):
                    alerts += 1
                    if args.format == "json":
                        print(json.dumps({"line": lineno, "rule": rule.name, "id": rule.id, "title": rule.title,
                                          "level": rule.level, "techniques": rule.techniques, "event": event}))
                    else:
                        print(f"line {lineno:<5} {rule.level:8} {','.join(rule.techniques):20} {rule.title}")
    print(f"{events} events, {alerts} alerts from {len(rules)} rules", file=sys.stderr)
    return 2 if alerts and args.fail_on_alert else 0


def coverage_rows(rules) -> list[tuple[str, str, list[str]]]:
    by_technique = defaultdict(list)
    for rule in rules:
        for technique in rule.techniques:
            by_technique[technique].append(rule.name)
    return [(t, technique_name(t), names) for t, names in sorted(by_technique.items())]


def cmd_coverage(args) -> int:
    print("| Technique | Name | Rules |\n| --- | --- | --- |")
    for technique, name, names in coverage_rows(_load(args)):
        print(f"| {technique} | {name} | {', '.join(f'`{n}`' for n in names)} |")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sigma-testbench", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, func, text in (
        ("lint", cmd_lint, "check rule metadata and that every rule has test cases"),
        ("test", cmd_test, "run every rule against its match / no_match events"),
        ("scan", cmd_scan, "run the rules over a JSON-lines event file ('-' for stdin)"),
        ("coverage", cmd_coverage, "print the ATT&CK technique coverage as a Markdown table"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("--rules", default="rules", help="rules directory (default: rules)")
        if name in ("lint", "test"):
            p.add_argument("--cases", default="cases", help="test case directory (default: cases)")
        if name == "scan":
            p.add_argument("events", help="JSON-lines file, one event per line")
            p.add_argument("--format", choices=("text", "json"), default="text")
            p.add_argument("--fail-on-alert", action="store_true", help="exit status 2 if any rule fires")
        p.set_defaults(func=func)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (SigmaError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
