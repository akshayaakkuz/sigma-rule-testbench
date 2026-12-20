"""Static checks for rule metadata and for the presence of test cases."""

from __future__ import annotations

import re
import uuid
from pathlib import Path

from .attack import TACTICS
from .cases import load_cases
from .matcher import Rule

REQUIRED = ("title", "id", "status", "description", "author", "date", "logsource", "detection", "falsepositives", "level", "tags")
LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
_TECHNIQUE = re.compile(r"attack\.t\d{4}(\.\d{3})?")


def lint_rule(rule: Rule, cases_dir: str | Path | None = None) -> list[str]:
    """Return a list of problems; an empty list means the rule is clean."""
    raw, problems = rule.raw, []
    for key in REQUIRED:
        if not raw.get(key):
            problems.append(f"missing or empty field '{key}'")
    try:
        if str(uuid.UUID(str(raw.get("id")))) != str(raw.get("id")):
            raise ValueError
    except ValueError:
        problems.append("'id' is not a lowercase UUID")
    if raw.get("level") and raw["level"] not in LEVELS:
        problems.append(f"'level' must be one of {sorted(LEVELS)}")
    if raw.get("status") and raw["status"] not in STATUSES:
        problems.append(f"'status' must be one of {sorted(STATUSES)}")
    if len(str(raw.get("title", ""))) > 80:
        problems.append("'title' is longer than 80 characters")
    logsource = raw.get("logsource")
    if isinstance(logsource, dict) and not ({"category", "service"} & set(logsource)):
        problems.append("'logsource' needs a 'category' or a 'service'")
    tags = rule.tags
    if tags and not any(_TECHNIQUE.fullmatch(t) for t in tags):
        problems.append("no ATT&CK technique tag (attack.tNNNN[.NNN])")
    for tag in tags:
        if tag != tag.lower():
            problems.append(f"tag '{tag}' is not lower case")
        elif tag.startswith("attack.") and not _TECHNIQUE.fullmatch(tag) and tag[7:] not in TACTICS:
            problems.append(f"tag '{tag}' is neither an ATT&CK tactic nor a technique id")
    for name in rule.unused_selections:
        problems.append(f"selection '{name}' is never used in the condition")
    if cases_dir is not None:
        try:
            cases = load_cases(rule, cases_dir)
        except ValueError as exc:
            problems.append(str(exc))
        else:
            if not any(c.should_match for c in cases):
                problems.append("no 'match' test case")
            if not any(not c.should_match for c in cases):
                problems.append("no 'no_match' test case")
    return problems


def lint_collection(rules: list[Rule], cases_dir: str | Path | None = None) -> dict[str, list[str]]:
    """Lint every rule and check ids, file names and case files across the set."""
    report = {str(r.path or r.id): lint_rule(r, cases_dir) for r in rules}
    seen_ids: dict[str, str] = {}
    seen_names: dict[str, str] = {}
    for rule in rules:
        key = str(rule.path or rule.id)
        for seen, value, label in ((seen_ids, rule.id, "id"), (seen_names, rule.name, "file name")):
            if value in seen:
                report[key].append(f"duplicate {label} (also used by {seen[value]})")
            else:
                seen[value] = key
    if cases_dir is not None and Path(cases_dir).is_dir():
        names = {r.name for r in rules}
        for path in sorted(Path(cases_dir).glob("*.yml")):
            if path.stem not in names:
                report.setdefault(str(path), []).append("case file has no matching rule")
    return report
