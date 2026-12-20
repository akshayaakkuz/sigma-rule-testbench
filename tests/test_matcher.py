import pytest

from sigma_testbench.matcher import Rule, SigmaError


def rule(detection):
    return Rule(raw={"detection": detection})


def hit(detection, event):
    return rule(detection).matches(event)


def test_plain_value_is_case_insensitive_and_exact():
    det = {"sel": {"User": "Root"}, "condition": "sel"}
    assert hit(det, {"User": "root"})
    assert not hit(det, {"User": "root2"})
    assert not hit(det, {})


def test_value_list_is_or_and_fields_are_and():
    det = {"sel": {"Image|endswith": ["/sh", "/bash"], "User": "app"}, "condition": "sel"}
    assert hit(det, {"Image": "/bin/bash", "User": "app"})
    assert not hit(det, {"Image": "/bin/bash", "User": "bob"})
    assert not hit(det, {"Image": "/bin/zsh", "User": "app"})


@pytest.mark.parametrize(
    "modifier, value, expected",
    [("contains", "xx abc yy", True), ("contains", "ab", False),
     ("startswith", "abc yy", True), ("startswith", "xx abc", False),
     ("endswith", "xx ABC", True), ("endswith", "abc yy", False)],
)
def test_string_modifiers(modifier, value, expected):
    assert hit({"sel": {f"F|{modifier}": "abc"}, "condition": "sel"}, {"F": value}) is expected


def test_contains_all_needs_every_value():
    det = {"sel": {"CommandLine|contains|all": ["delete", "shadows"]}, "condition": "sel"}
    assert hit(det, {"CommandLine": "vssadmin Delete Shadows /all"})
    assert not hit(det, {"CommandLine": "vssadmin list shadows"})


def test_wildcards_and_escapes():
    assert hit({"sel": {"F": "a*z"}, "condition": "sel"}, {"F": "a-middle-z"})
    assert hit({"sel": {"F": "a?z"}, "condition": "sel"}, {"F": "abz"})
    assert not hit({"sel": {"F": "a?z"}, "condition": "sel"}, {"F": "az"})
    assert hit({"sel": {"F": r"a\*z"}, "condition": "sel"}, {"F": "a*z"})
    assert not hit({"sel": {"F": r"a\*z"}, "condition": "sel"}, {"F": "abz"})


def test_trailing_backslash_with_contains_is_literal():
    det = {"sel": {"CommandLine|contains": "\\Temp\\"}, "condition": "sel"}
    assert hit(det, {"CommandLine": r"C:\Temp\a.exe"})
    assert not hit(det, {"CommandLine": r"C:\Temporary\a.exe"})


def test_regex_modifier_is_case_sensitive_search():
    det = {"sel": {"CommandLine|re": r"\|\s*sh\b"}, "condition": "sel"}
    assert hit(det, {"CommandLine": "curl x |  sh"})
    assert not hit(det, {"CommandLine": "curl x | SH"})
    assert not hit(det, {"CommandLine": "curl x | sha256sum"})


def test_cidr_modifier():
    det = {"sel": {"SourceIp|cidr": "10.0.0.0/8"}, "condition": "sel"}
    assert hit(det, {"SourceIp": "10.20.30.40"})
    assert not hit(det, {"SourceIp": "192.0.2.1"})
    assert not hit(det, {"SourceIp": "not-an-ip"})


def test_null_and_exists():
    assert hit({"sel": {"User": None}, "condition": "sel"}, {"Image": "x"})
    assert not hit({"sel": {"User": None}, "condition": "sel"}, {"User": "bob"})
    assert hit({"sel": {"User|exists": True}, "condition": "sel"}, {"User": "bob"})
    assert hit({"sel": {"User|exists": False}, "condition": "sel"}, {})


def test_numbers_and_list_valued_event_fields():
    assert hit({"sel": {"EventID": 4625}, "condition": "sel"}, {"EventID": "4625"})
    assert hit({"sel": {"Groups": "admins"}, "condition": "sel"}, {"Groups": ["users", "Admins"]})


def test_selection_as_list_of_maps_is_or():
    det = {"sel": [{"A": 1}, {"B": 2}], "condition": "sel"}
    assert hit(det, {"B": 2})
    assert not hit(det, {"A": 2, "B": 1})


def test_keyword_selection_searches_every_field():
    det = {"keywords": ["mimikatz"], "condition": "keywords"}
    assert hit(det, {"CommandLine": "run Mimikatz.exe"})
    assert not hit(det, {"CommandLine": "run notepad.exe"})


def test_condition_precedence_not_and_or():
    det = {"a": {"A": 1}, "b": {"B": 1}, "c": {"C": 1}, "condition": "a or b and not c"}
    assert hit(det, {"A": 1, "C": 1})          # a alone is enough
    assert hit(det, {"B": 1})                  # b and not c
    assert not hit(det, {"B": 1, "C": 1})
    det["condition"] = "(a or b) and not c"
    assert not hit(det, {"A": 1, "C": 1})


def test_quantifiers():
    base = {"sel_a": {"A": 1}, "sel_b": {"B": 1}, "filter": {"C": 1}}
    assert hit({**base, "condition": "1 of sel_* and not filter"}, {"B": 1})
    assert not hit({**base, "condition": "1 of sel_* and not filter"}, {"B": 1, "C": 1})
    assert not hit({**base, "condition": "all of sel_* and not filter"}, {"B": 1})
    assert hit({**base, "condition": "2 of them"}, {"A": 1, "C": 1})
    assert not hit({**base, "condition": "all of them"}, {"A": 1, "B": 1})


def test_unused_selection_is_reported():
    r = rule({"a": {"A": 1}, "b": {"B": 1}, "condition": "a"})
    assert r.unused_selections == ["b"]


@pytest.mark.parametrize(
    "detection",
    [
        {"a": {"A": 1}, "condition": "a and missing"},
        {"a": {"A": 1}, "condition": "a | count() > 5"},
        {"a": {"A": 1}, "condition": "a", "timeframe": "5m"},
        {"a": {"A|base64offset": "x"}, "condition": "a"},
        {"a": {"A|re": "("}, "condition": "a"},
        {"a": {"A": 1}, "condition": "(a"},
        {"a": {"A": 1}, "condition": "a a"},
        {"a": {"A": 1}, "condition": "1 of nothing_*"},
        {"a": {"A": 1}, "condition": ["a"]},
        {"condition": "a"},
    ],
)
def test_unsupported_or_malformed_rules_raise(detection):
    with pytest.raises(SigmaError):
        rule(detection)


def test_explain_lists_each_selection():
    r = rule({"a": {"A": 1}, "b": {"B": 1}, "condition": "a and b"})
    assert r.explain({"A": 1}) == {"a": True, "b": False}
