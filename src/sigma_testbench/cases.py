"""Test cases for rules: events that must match and look-alikes that must not.

Each rule ``rules/<area>/<name>.yml`` has a case file ``cases/<name>.yml``:

    rule: <rule id>
    match:
      - name: short description
        event: {Image: /usr/bin/bash, CommandLine: "..."}
    no_match:
      - name: benign look-alike
        event: {...}
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from .matcher import Rule


@dataclass(frozen=True)
class Case:
    rule_name: str
    name: str
    event: dict
    should_match: bool


@dataclass(frozen=True)
class CaseResult:
    case: Case
    matched: bool
    selections: dict

    @property
    def passed(self) -> bool:
        return self.matched == self.case.should_match


def case_path(rule: Rule, cases_dir: str | Path) -> Path:
    return Path(cases_dir) / f"{rule.name}.yml"


def load_cases(rule: Rule, cases_dir: str | Path) -> list[Case]:
    """Load the cases for one rule. Raises ValueError on a malformed file."""
    path = case_path(rule, cases_dir)
    if not path.exists():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: case file is not a YAML map")
    if str(data.get("rule")) != rule.id:
        raise ValueError(f"{path}: 'rule' must be the rule id {rule.id}")
    cases = []
    for key, should_match in (("match", True), ("no_match", False)):
        for i, entry in enumerate(data.get(key) or []):
            if not isinstance(entry, dict) or not isinstance(entry.get("event"), dict):
                raise ValueError(f"{path}: {key}[{i}] needs a 'name' and an 'event' map")
            cases.append(Case(rule.name, str(entry.get("name", f"{key}[{i}]")), entry["event"], should_match))
    return cases


def run_cases(rule: Rule, cases: list[Case]) -> list[CaseResult]:
    return [CaseResult(c, rule.matches(c.event), rule.explain(c.event)) for c in cases]
