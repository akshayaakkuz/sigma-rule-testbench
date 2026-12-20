"""Every bundled rule must lint clean and behave as its case file says."""

from pathlib import Path

import pytest

from sigma_testbench.cases import load_cases
from sigma_testbench.lint import lint_collection
from sigma_testbench.matcher import load_rules

ROOT = Path(__file__).resolve().parents[1]
RULES = load_rules(ROOT / "rules")
CASES = [(r, c) for r in RULES for c in load_cases(r, ROOT / "cases")]


def test_rules_were_found():
    assert len(RULES) >= 10


def test_collection_lints_clean():
    problems = {k: v for k, v in lint_collection(RULES, ROOT / "cases").items() if v}
    assert problems == {}


@pytest.mark.parametrize("rule, case", CASES, ids=[f"{c.rule_name}::{c.name}" for _, c in CASES])
def test_case(rule, case):
    assert rule.matches(case.event) is case.should_match, rule.explain(case.event)


def test_benign_lookalikes_trigger_no_rule_at_all():
    hits = [(r.name, c.rule_name, c.name) for _, c in CASES if not c.should_match
            for r in RULES if r.matches(c.event)]
    assert hits == []


def test_every_rule_names_a_technique():
    assert all(r.techniques for r in RULES)
