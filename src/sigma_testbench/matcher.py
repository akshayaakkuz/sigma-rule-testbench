"""Evaluate a documented subset of Sigma detection logic against flat events.

Supported:
  * selections as a field map (AND), a list of field maps (OR) or a list of
    keywords (any field contains the keyword)
  * value lists (OR), ``null`` (field absent or empty)
  * modifiers: contains, startswith, endswith, all, re, cidr, exists
  * ``*`` and ``?`` wildcards in plain string values (backslash-escaped ones
    are literal)
  * conditions with and / or / not, parentheses, ``1 of``, ``all of``,
    ``N of``, selection-name wildcards and ``them``

Not supported (raises SigmaError): aggregations and ``timeframe``, correlation
rules, nested field paths, and modifiers not listed above. String comparison
is case-insensitive except for ``re``.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Callable

import yaml

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cidr", "exists"}
_TOKEN = re.compile(r"\(|\)|[^\s()]+")


class SigmaError(ValueError):
    """The rule uses something outside the supported subset, or is malformed."""


# ---------------------------------------------------------------- values ----

def _wildcard_body(pattern: str) -> str:
    """Translate Sigma wildcards to a regex body.

    ``*`` and ``?`` are wildcards; ``\\*`` and ``\\?`` are the literal characters;
    ``\\\\`` is one backslash; any other backslash is taken literally.
    """
    out, i = [], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return "".join(out)


def _compile_value(pattern: Any, mods: list[str]) -> Callable[[Any], bool]:
    """Return a predicate for one pattern applied to one (scalar) event value."""
    if "re" in mods:
        try:
            rx = re.compile(str(pattern))
        except re.error as exc:
            raise SigmaError(f"invalid regular expression {pattern!r}: {exc}") from exc
        return lambda v: v is not None and rx.search(str(v)) is not None
    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(str(pattern), strict=False)
        except ValueError as exc:
            raise SigmaError(f"invalid CIDR {pattern!r}") from exc

        def in_net(v: Any) -> bool:
            try:
                return ipaddress.ip_address(str(v)) in net
            except ValueError:
                return False

        return in_net
    if pattern is None:
        return lambda v: v is None or v == ""
    if isinstance(pattern, bool) or not isinstance(pattern, str):
        text = str(pattern).lower()
        return lambda v: v is not None and (v == pattern or str(v).lower() == text)
    body = _wildcard_body(pattern)
    if "contains" in mods:
        body = f".*{body}.*"
    elif "startswith" in mods:
        body = f"{body}.*"
    elif "endswith" in mods:
        body = f".*{body}"
    rx = re.compile(body, re.IGNORECASE | re.DOTALL)
    return lambda v: v is not None and rx.fullmatch(str(v)) is not None


def _compile_field(key: str, value: Any) -> Callable[[dict], bool]:
    name, *mods = key.split("|")
    unknown = set(mods) - SUPPORTED_MODIFIERS
    if unknown:
        raise SigmaError(f"unsupported modifier(s) {sorted(unknown)} on field {name!r}")
    if "exists" in mods:
        want = bool(value)
        return lambda ev: (name in ev and ev[name] is not None) == want
    patterns = value if isinstance(value, list) else [value]
    if not patterns:
        raise SigmaError(f"field {name!r} has an empty value list")
    preds = [_compile_value(p, mods) for p in patterns]
    combine = all if "all" in mods else any

    def check(ev: dict) -> bool:
        actual = ev.get(name)
        values = actual if isinstance(actual, list) else [actual]
        return combine(any(p(v) for v in values) for p in preds)

    return check


def _compile_selection(name: str, definition: Any) -> Callable[[dict], bool]:
    if isinstance(definition, dict):
        if not definition:
            raise SigmaError(f"selection {name!r} is empty")
        checks = [_compile_field(k, v) for k, v in definition.items()]
        return lambda ev: all(c(ev) for c in checks)
    if isinstance(definition, list) and definition:
        if all(isinstance(item, dict) for item in definition):
            subs = [_compile_selection(name, item) for item in definition]
            return lambda ev: any(s(ev) for s in subs)
        if all(isinstance(item, (str, int, float)) for item in definition):
            words = [str(item).lower() for item in definition]
            return lambda ev: any(
                w in str(v).lower() for v in ev.values() if v is not None for w in words
            )
    raise SigmaError(f"selection {name!r} must be a map, a list of maps or a list of keywords")


# ------------------------------------------------------------- condition ----

class _ConditionParser:
    """Recursive-descent parser; builds a closure over selection results."""

    def __init__(self, text: str, names: list[str]):
        if "|" in text:
            raise SigmaError("aggregation conditions ('| count() ...') are not supported")
        self.tokens = _TOKEN.findall(text)
        self.pos = 0
        self.names = names
        self.used: set[str] = set()

    def parse(self) -> Callable[[Callable[[str], bool]], bool]:
        if not self.tokens:
            raise SigmaError("empty condition")
        node = self._or()
        if self.pos != len(self.tokens):
            raise SigmaError(f"unexpected token {self.tokens[self.pos]!r} in condition")
        return node

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> str:
        tok = self._peek()
        if tok is None:
            raise SigmaError("condition ends unexpectedly")
        self.pos += 1
        return tok

    def _or(self):
        parts = [self._and()]
        while (self._peek() or "").lower() == "or":
            self._next()
            parts.append(self._and())
        return parts[0] if len(parts) == 1 else (lambda get: any(p(get) for p in parts))

    def _and(self):
        parts = [self._not()]
        while (self._peek() or "").lower() == "and":
            self._next()
            parts.append(self._not())
        return parts[0] if len(parts) == 1 else (lambda get: all(p(get) for p in parts))

    def _not(self):
        if (self._peek() or "").lower() == "not":
            self._next()
            inner = self._not()
            return lambda get: not inner(get)
        return self._atom()

    def _atom(self):
        tok = self._next()
        if tok == "(":
            node = self._or()
            if self._next() != ")":
                raise SigmaError("missing ')' in condition")
            return node
        if tok == ")":
            raise SigmaError("unexpected ')' in condition")
        nxt = self._peek()
        if nxt is not None and nxt.lower() == "of" and (tok.lower() == "all" or tok.isdigit()):
            self._next()
            pattern = self._next()
            targets = (
                list(self.names)
                if pattern.lower() == "them"
                else [n for n in self.names if fnmatchcase(n, pattern)]
            )
            if not targets:
                raise SigmaError(f"'{tok} of {pattern}' matches no selection")
            self.used.update(targets)
            if tok.lower() == "all":
                return lambda get: all(get(n) for n in targets)
            need = int(tok)
            return lambda get: sum(1 for n in targets if get(n)) >= need
        if tok not in self.names:
            raise SigmaError(f"condition refers to unknown selection {tok!r}")
        self.used.add(tok)
        return lambda get: get(tok)


# ------------------------------------------------------------------ rule ----

@dataclass
class Rule:
    """One parsed Sigma rule."""

    raw: dict
    path: Path | None = None
    selections: dict[str, Callable[[dict], bool]] = field(default_factory=dict)
    unused_selections: list[str] = field(default_factory=list)
    _condition: Callable[[Callable[[str], bool]], bool] | None = None

    def __post_init__(self) -> None:
        detection = self.raw.get("detection")
        if not isinstance(detection, dict):
            raise SigmaError("rule has no 'detection' map")
        if "timeframe" in detection:
            raise SigmaError("'timeframe' / aggregation rules are not supported")
        condition = detection.get("condition")
        if not isinstance(condition, str):
            raise SigmaError("'detection.condition' must be a single string")
        self.selections = {
            name: _compile_selection(name, definition)
            for name, definition in detection.items()
            if name != "condition"
        }
        if not self.selections:
            raise SigmaError("rule defines no selections")
        parser = _ConditionParser(condition, list(self.selections))
        self._condition = parser.parse()
        self.unused_selections = [n for n in self.selections if n not in parser.used]

    @property
    def title(self) -> str:
        return str(self.raw.get("title", ""))

    @property
    def id(self) -> str:
        return str(self.raw.get("id", ""))

    @property
    def level(self) -> str:
        return str(self.raw.get("level", ""))

    @property
    def tags(self) -> list[str]:
        return [str(t) for t in self.raw.get("tags") or []]

    @property
    def techniques(self) -> list[str]:
        """ATT&CK technique IDs from the tags, e.g. ['T1059.004']."""
        return sorted(
            t[len("attack."):].upper() for t in self.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)
        )

    @property
    def name(self) -> str:
        return self.path.stem if self.path else self.id

    def explain(self, event: dict) -> dict[str, bool]:
        """Which selections hold for this event (useful when a test fails)."""
        return {name: check(event) for name, check in self.selections.items()}

    def matches(self, event: dict) -> bool:
        cache: dict[str, bool] = {}

        def get(name: str) -> bool:
            if name not in cache:
                cache[name] = self.selections[name](event)
            return cache[name]

        return bool(self._condition(get))


def load_rule(path: str | Path) -> Rule:
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise SigmaError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise SigmaError(f"{path}: rule file is not a YAML map")
    try:
        return Rule(raw=raw, path=path)
    except SigmaError as exc:
        raise SigmaError(f"{path}: {exc}") from exc


def load_rules(directory: str | Path) -> list[Rule]:
    """Load every *.yml rule under a directory, sorted by path."""
    return [load_rule(p) for p in sorted(Path(directory).rglob("*.yml"))]
