import json
from pathlib import Path

import yaml

from sigma_testbench.cli import main
from sigma_testbench.lint import lint_collection, lint_rule
from sigma_testbench.matcher import load_rule, load_rules

ROOT = Path(__file__).resolve().parents[1]
GOOD = {
    "title": "Test rule", "id": "3f0d2b5e-6f0a-4c59-9d0e-0d6a3c1b7a11", "status": "experimental",
    "description": "d", "author": "a", "date": "2026-12-19",
    "logsource": {"product": "linux", "category": "process_creation"},
    "detection": {"sel": {"Image|endswith": "/nc"}, "condition": "sel"},
    "falsepositives": ["none known"], "level": "low", "tags": ["attack.execution", "attack.t1059.004"],
}


def write(tmp_path, name, raw):
    path = tmp_path / "rules" / f"{name}.yml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(yaml.safe_dump(raw))
    return path


def test_good_rule_without_cases_is_clean(tmp_path):
    assert lint_rule(load_rule(write(tmp_path, "good", GOOD))) == []


def test_metadata_problems_are_reported(tmp_path):
    bad = {**GOOD, "id": "not-a-uuid", "level": "severe", "tags": ["attack.T1059", "attack.made_up"]}
    del bad["falsepositives"]
    problems = "\n".join(lint_rule(load_rule(write(tmp_path, "bad", bad))))
    for expected in ("falsepositives", "UUID", "'level'", "not lower case", "attack.made_up", "no ATT&CK technique"):
        assert expected in problems


def test_missing_cases_and_duplicates_are_reported(tmp_path):
    write(tmp_path, "one", GOOD)
    write(tmp_path, "two", GOOD)
    cases = tmp_path / "cases"
    cases.mkdir()
    (cases / "one.yml").write_text(yaml.safe_dump({
        "rule": GOOD["id"],
        "match": [{"name": "nc", "event": {"Image": "/usr/bin/nc"}}],
        "no_match": [{"name": "ls", "event": {"Image": "/usr/bin/ls"}}],
    }))
    (cases / "orphan.yml").write_text("rule: x\n")
    report = lint_collection(load_rules(tmp_path / "rules"), cases)
    by_name = {Path(k).name: v for k, v in report.items()}
    assert by_name["one.yml"] == []
    assert any("no 'match' test case" in p for p in by_name["two.yml"])
    assert any("duplicate id" in p for p in by_name["two.yml"])
    assert by_name["orphan.yml"] == ["case file has no matching rule"]


def test_cli_lint_and_test_pass_on_the_repository(capsys):
    args = ["--rules", str(ROOT / "rules"), "--cases", str(ROOT / "cases")]
    assert main(["lint", *args]) == 0
    assert main(["test", *args]) == 0
    assert "cases passed" in capsys.readouterr().out


def test_cli_test_fails_when_a_case_is_wrong(tmp_path, capsys):
    write(tmp_path, "one", GOOD)
    cases = tmp_path / "cases"
    cases.mkdir()
    (cases / "one.yml").write_text(yaml.safe_dump({
        "rule": GOOD["id"], "match": [{"name": "should hit but will not", "event": {"Image": "/usr/bin/ls"}}],
    }))
    assert main(["test", "--rules", str(tmp_path / "rules"), "--cases", str(cases)]) == 1
    assert "expected match: should hit but will not" in capsys.readouterr().out


def test_cli_scan_reports_alerts_as_json(capsys):
    events = ROOT / "examples" / "events.jsonl"
    assert main(["scan", str(events), "--rules", str(ROOT / "rules"), "--format", "json"]) == 0
    alerts = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert {a["rule"] for a in alerts} == {
        "lnx_download_piped_to_shell", "lnx_shell_history_cleared", "lnx_shadow_file_read",
        "win_office_spawns_script_host", "win_powershell_encoded_command", "win_shadow_copy_deletion",
    }
    assert main(["scan", str(events), "--rules", str(ROOT / "rules"), "--fail-on-alert"]) == 2


def test_cli_reports_a_broken_rule_instead_of_crashing(tmp_path, capsys):
    write(tmp_path, "broken", {**GOOD, "detection": {"sel": {"A": 1}, "condition": "sel | count() > 3"}})
    assert main(["lint", "--rules", str(tmp_path / "rules")]) == 1
    assert "not supported" in capsys.readouterr().err
