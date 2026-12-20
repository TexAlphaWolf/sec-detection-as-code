"""Sigma rules read from YAML and evaluated against events, written from the Sigma specification.

A rule is compiled once into plain Python matchers; an event is a flat dictionary of field names to values. What the
specification leaves open is decided as pySigma decides it (the windash characters, the base64 offsets, regular
expressions searched anywhere in the value and case-sensitive unless `|i`), so the two can be compared rule by rule
(see `reference.py`). A rule that uses something this module does not implement raises `Unsupported` and is counted,
never guessed at.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

import yaml

from . import condition as C

Event = Mapping[str, Any]
Test = Callable[[dict[str, Any]], bool]

ANY = object()  # "*" in a Sigma string
ONE = object()  # "?"
Part = str | object

STRING_MODIFIERS = {"contains", "startswith", "endswith"}
ENCODINGS = {"base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "windash"}
KNOWN = (
    STRING_MODIFIERS
    | ENCODINGS
    | {"all", "re", "i", "m", "s", "cidr", "exists", "cased", "gt", "gte", "lt", "lte", "fieldref"}
)
DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")


class Unsupported(ValueError):
    """The rule uses a part of Sigma this evaluator does not implement."""


class RuleError(ValueError):
    """The rule is not valid Sigma."""


def parse_string(text: str) -> list[Part]:
    """A Sigma string as literal text and wildcards: `*` and `?` are wildcards, `\\*`, `\\?` and `\\\\` are literal, any
    other backslash is a literal backslash."""
    parts: list[Part] = []
    buf: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            buf.append(text[i + 1])
            i += 2
            continue
        if c in "*?":
            if buf:
                parts.append("".join(buf))
                buf = []
            parts.append(ANY if c == "*" else ONE)
        else:
            buf.append(c)
        i += 1
    if buf:
        parts.append("".join(buf))
    return parts


def literal(parts: list[Part]) -> str:
    if any(not isinstance(p, str) for p in parts):
        raise RuleError("base64 encoding of a value with wildcards is not allowed")
    return "".join(p for p in parts if isinstance(p, str))


def _encode(parts_list: list[list[Part]], mod: str) -> list[list[Part]]:
    out: list[list[Part]] = []
    for parts in parts_list:
        if mod == "windash":
            out.extend(_windash(parts))
        elif mod in ("wide", "utf16le"):
            out.append([p.encode("utf-16le").decode("latin-1") if isinstance(p, str) else p for p in parts])
        elif mod == "utf16be":
            out.append([p.encode("utf-16be").decode("latin-1") if isinstance(p, str) else p for p in parts])
        elif mod == "utf16":
            out.append(["\xff\xfe" + literal(parts).encode("utf-16le").decode("latin-1")])
        elif mod == "base64":
            out.append([base64.b64encode(literal(parts).encode("latin-1")).decode()])
        elif mod == "base64offset":
            data = literal(parts).encode("latin-1")
            starts, ends = (0, 2, 3), (None, -3, -2)
            for i in range(3):
                out.append([base64.b64encode(b" " * i + data)[starts[i] : ends[(len(data) + i) % 3]].decode()])
    return out


WINDASH = re.compile(r"\B[-/]\b")


def _windash(parts: list[Part]) -> list[list[Part]]:
    """Dash spellings, as pySigma's SQLite backend expands them.

    With at most three dash characters in the value every one of them is expanded; otherwise only the
    `-` or `/` that start a word, and at most three of those (pySigma core's rule).
    """
    total = sum(p.count(d) for p in parts if isinstance(p, str) for d in DASHES)
    every = re.compile("[" + re.escape("".join(DASHES)) + "]")
    finder = every if total <= 3 else WINDASH
    pieces: list[Part] = []
    slots = 0
    for p in parts:
        if not isinstance(p, str):
            pieces.append(p)
            continue
        last = 0
        for m in finder.finditer(p):
            pieces.append(p[last : m.start()])
            pieces.append(("dash",))
            slots += 1
            last = m.end()
        pieces.append(p[last:])
    if slots > 3:
        raise RuleError("windash expands at most three dashes in one value")
    variants: list[list[Part]] = [[]]
    for piece in pieces:
        if isinstance(piece, tuple):
            variants = [[*v, d] for v in variants for d in DASHES]
        else:
            variants = [[*v, piece] for v in variants]
    return variants


Matcher = Callable[[str], object]


def to_regex(parts: list[Part], mode: str, cased: bool) -> Matcher:
    """A function that tells whether a text matches the value: equal (the whole text), or containing it, starting or
    ending with it; with `*` and `?` as wildcards. Searching instead of wrapping in `.*` keeps long texts fast."""
    body = "".join(re.escape(p) if isinstance(p, str) else ".*" if p is ANY else "." for p in parts)
    flags = re.DOTALL | (0 if cased else re.IGNORECASE)
    if mode == "contains":
        return re.compile(body, flags).search
    if mode == "startswith":
        return re.compile(body, flags).match
    if mode == "endswith":
        return re.compile(body + r"\Z", flags).search
    return re.compile(body, flags).fullmatch


def text_of(value: Any) -> str | None:
    """An event value as the text a Sigma string is matched against (None: the field has no value)."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    if isinstance(value, int | float):
        return str(value)
    return json.dumps(value, ensure_ascii=False)


def lookup(event: dict[str, Any], name: str) -> Any:
    """A field by name, case-insensitive (as SQLite columns are); `event` carries its lower-case index under ''."""
    index = event.get("")
    if index is None:
        index = {k.lower(): k for k in event if k}
        event[""] = index
    key = index.get(name.lower())
    return None if key is None else event[key]


def _number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def compile_field(spec: str, values: Any) -> Test:
    """The test for one `field|modifier...: value(s)` entry."""
    name, *mods = spec.split("|")
    for m in mods:
        if m not in KNOWN:
            raise Unsupported(f"modifier '{m}' is not supported")
    items = values if isinstance(values, list) else [values]
    if not items:
        raise RuleError(f"'{spec}' has an empty list of values")
    every = "all" in mods

    if "exists" in mods:
        want = bool(items[0])
        return lambda e: (lookup(e, name) is not None) == want

    if "fieldref" in mods:
        mode = next((m for m in mods if m in STRING_MODIFIERS), "eq")
        refs = [str(v) for v in items]

        def by_ref(e: dict[str, Any], ref: str) -> bool:
            a, b = text_of(lookup(e, name)), text_of(lookup(e, ref))
            if a is None or b is None:
                return False
            a, b = (a, b) if "cased" in mods else (a.lower(), b.lower())
            return {"eq": a == b, "contains": b in a, "startswith": a.startswith(b), "endswith": a.endswith(b)}[mode]

        return _combine([partial(by_ref, ref=r) for r in refs], every)

    if "cidr" in mods:
        nets = [ipaddress.ip_network(str(v), strict=False) for v in items]

        def in_net(e: dict[str, Any], net: Any) -> bool:
            t = text_of(lookup(e, name))
            try:
                return t is not None and ipaddress.ip_address(t) in net
            except ValueError:
                return False

        return _combine([partial(in_net, net=n) for n in nets], every)

    cmp = next((m for m in mods if m in ("gt", "gte", "lt", "lte")), None)
    if cmp:
        ops: dict[str, Callable[[float, float], bool]] = {
            "gt": lambda a, b: a > b,
            "gte": lambda a, b: a >= b,
            "lt": lambda a, b: a < b,
            "lte": lambda a, b: a <= b,
        }

        def compare(e: dict[str, Any], limit: float) -> bool:
            v = _number(lookup(e, name))
            return v is not None and ops[cmp](v, limit)

        numbers = [_number(v) for v in items]
        limits = [x for x in numbers if x is not None]
        if len(limits) != len(numbers):
            raise RuleError(f"'{spec}' needs numbers")
        return _combine([partial(compare, limit=x) for x in limits], every)

    if "re" in mods:
        flags = (
            (re.IGNORECASE if "i" in mods else 0)
            | (re.MULTILINE if "m" in mods else 0)
            | (re.DOTALL if "s" in mods else 0)
        )
        pats = [re.compile(str(v), flags) for v in items]

        def search(e: dict[str, Any], p: re.Pattern[str]) -> bool:
            t = text_of(lookup(e, name))
            return t is not None and p.search(t) is not None

        return _combine([partial(search, p=p) for p in pats], every)

    mode = next((m for m in mods if m in STRING_MODIFIERS), "eq")
    tests: list[Test] = []
    for v in items:
        if v is None:
            tests.append(lambda e: lookup(e, name) in (None,))
            continue
        if isinstance(v, bool | int | float) and not mods:
            wanted = (text_of(v) or "").lower()

            def same(e: dict[str, Any], w: str = wanted) -> bool:
                t = text_of(lookup(e, name))
                return t is not None and t.lower() == w

            tests.append(same)
            continue
        variants = [parse_string(str(v))]
        for m in mods:
            if m in ENCODINGS:
                variants = _encode(variants, m)
        matchers = [to_regex(p, mode, "cased" in mods) for p in variants]

        def match(e: dict[str, Any], ps: list[Matcher] = matchers) -> bool:
            t = text_of(lookup(e, name))
            return t is not None and any(p(t) for p in ps)

        tests.append(match)
    return _combine(tests, every)


def _combine(tests: list[Test], every: bool) -> Test:
    if len(tests) == 1:
        return tests[0]
    if every:
        return lambda e: all(t(e) for t in tests)
    return lambda e: any(t(e) for t in tests)


def compile_keywords(values: list[Any]) -> Test:
    """Keywords: a value found anywhere in the event (any field's text contains it)."""
    pats = [to_regex(parse_string(str(v)), "contains", False) for v in values]

    def found(e: dict[str, Any]) -> bool:
        texts = [t for k, v in e.items() if k and (t := text_of(v)) is not None]
        return any(p(t) for p in pats for t in texts)

    return found


def compile_search(body: Any) -> Test:
    """A search identifier: a map (all fields), a list of maps (any), or a list of keywords."""
    if isinstance(body, dict):
        if not body:
            raise RuleError("a search identifier is an empty map")
        return _combine([compile_field(str(k), v) for k, v in body.items()], True)
    if isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        return _combine([compile_search(x) for x in body], False)
    if isinstance(body, list) and body and all(not isinstance(x, dict | list) for x in body):
        return compile_keywords(body)
    if isinstance(body, str | int):
        return compile_keywords([body])
    raise RuleError("a search identifier must be a map, a list of maps or a list of keywords")


def evaluate(node: C.Node, tests: dict[str, Test], event: dict[str, Any]) -> bool:
    if isinstance(node, C.Name):
        return tests[node.name](event)
    if isinstance(node, C.Not):
        return not evaluate(node.item, tests, event)
    if isinstance(node, C.And):
        return all(evaluate(i, tests, event) for i in node.items)
    return any(evaluate(i, tests, event) for i in node.items)


@dataclass
class Rule:
    id: str
    title: str
    path: str
    status: str | None
    level: str | None
    tags: list[str]
    logsource: dict[str, str]
    detection: dict[str, Any]
    conditions: list[str]
    raw: dict[str, Any] = field(repr=False)
    tree: list[C.Node] = field(default_factory=list, repr=False)
    tests: dict[str, Test] = field(default_factory=dict, repr=False)

    @property
    def techniques(self) -> list[str]:
        """ATT&CK technique IDs from the tags (attack.t1003.001 gives T1003.001)."""
        return sorted({t.split(".", 1)[1].upper() for t in self.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)})

    def compile(self) -> Rule:
        names = [k for k in self.detection if k != "condition"]
        self.tree = [C.parse(c, names) for c in self.conditions]
        used = set().union(*(C.names_in(t) for t in self.tree))
        self.tests = {n: compile_search(self.detection[n]) for n in names if n in used}
        return self

    def matches(self, event: dict[str, Any]) -> bool:
        return any(evaluate(t, self.tests, event) for t in self.tree)


def rule_from_dict(doc: Any, path: str = "") -> Rule:
    if not isinstance(doc, dict):
        raise RuleError("a rule is a YAML map")
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise RuleError("the rule has no detection with a condition")
    cond = det["condition"]
    conditions = cond if isinstance(cond, list) else [cond]
    if not all(isinstance(c, str) for c in conditions):
        raise RuleError("the condition must be text")
    if "correlation" in doc:
        raise Unsupported("correlation rules are not supported")
    logsource = doc.get("logsource") or {}
    return Rule(
        id=str(doc.get("id", "")),
        title=str(doc.get("title", "")),
        path=path,
        status=doc.get("status"),
        level=doc.get("level"),
        tags=[str(t).lower() for t in doc.get("tags") or []],
        logsource={k: str(v).lower() for k, v in logsource.items() if k in ("product", "category", "service")},
        detection=det,
        conditions=conditions,
        raw=doc,
    )


def load_text(text: str, path: str = "") -> list[Rule]:
    """The rules in one YAML file (a file can hold several documents)."""
    docs = [d for d in yaml.safe_load_all(text) if d is not None]
    if not docs:
        raise RuleError("the file is empty")
    if any(isinstance(d, dict) and "action" in d for d in docs):
        raise Unsupported("rule collections with 'action' are not supported")
    return [rule_from_dict(d, path) for d in docs]


def load_dir(root: str | Path) -> tuple[list[Rule], list[tuple[str, str]]]:
    """Every rule under `root` (sorted by path), compiled; and the files that could not be used, with the reason."""
    root = Path(root)
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*.yml") if not p.name.endswith(".test.yml"))
    rules: list[Rule] = []
    skipped: list[tuple[str, str]] = []
    for f in files:
        rel = f.name if root.is_file() else f.relative_to(root).as_posix()
        try:
            for r in load_text(f.read_text(encoding="utf-8"), rel):
                rules.append(r.compile())
        except (Unsupported, RuleError, C.ConditionError, yaml.YAMLError, re.error, ValueError) as e:
            skipped.append((rel, f"{type(e).__name__}: {e}"))
    return rules, skipped
