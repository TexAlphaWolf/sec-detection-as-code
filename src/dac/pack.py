"""The rule pack as code: every rule is linted, and its tests (`<rule>.test.yml`, events that must match and events
that must not) run through both evaluators, log source included."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import attack as A
from . import events as E
from . import reference as R
from .sigma import Rule, load_text

REQUIRED = (
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "level",
)
STATUSES = {"stable", "test", "experimental"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
TAG = re.compile(r"attack\.(t\d{4}(\.\d{3})?|[a-z-]+)")
NAME = re.compile(r"[a-z0-9_]+\.yml")


@dataclass
class Finding:
    path: str
    message: str


@dataclass
class TestResult:
    path: str
    title: str
    techniques: list[str]
    level: str | None
    cases: int = 0
    failures: list[str] = field(default_factory=list)


def lint_tags(tags: list[str]) -> list[str]:
    """ATT&CK tags checked against the current Enterprise matrix: tactics exist, techniques are neither revoked nor
    deprecated, and every technique belongs to one of the rule's tactics."""
    out: list[str] = []
    tactics = A.tactics()
    rule_tactics: set[str] = set()
    techniques: list[str] = []
    for t in tags:
        m = TAG.fullmatch(t)
        if not m:
            out.append(f"tag '{t}' is not attack.<tactic> or attack.t<number>")
        elif m.group(1).startswith("t"):
            techniques.append(m.group(1).upper())
        elif m.group(1) in tactics:
            rule_tactics.add(m.group(1))
        else:
            out.append(f"tag '{t}' is not an ATT&CK {A.version()} tactic")
    if not techniques:
        out.append("no ATT&CK technique tag")
    if not rule_tactics:
        out.append("no ATT&CK tactic tag")
    for t in techniques:
        why = A.problem(t)
        if why:
            out.append(why)
        elif rule_tactics and not rule_tactics & set(A.tactics_of(t)):
            out.append(f"{t} belongs to {', '.join(A.tactics_of(t))}, not to the rule's tactics")
    return out


def lint_doc(doc: Any, path: str) -> list[str]:
    """What is wrong with one rule document (empty: nothing)."""
    out: list[str] = []
    if not isinstance(doc, dict):
        return ["not a YAML map"]
    for k in REQUIRED:
        if k not in doc:
            out.append(f"missing '{k}'")
    try:
        u = uuid.UUID(str(doc.get("id", "")))
        if u.version != 4 or str(u) != str(doc.get("id")):
            out.append("id is not a lower-case UUID version 4")
    except ValueError:
        out.append("id is not a UUID")
    if doc.get("status") not in STATUSES:
        out.append(f"status must be one of {sorted(STATUSES)}")
    if doc.get("level") not in LEVELS:
        out.append(f"level must be one of {sorted(LEVELS)}")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(doc.get("date", ""))):
        out.append("date must be YYYY-MM-DD")
    out += lint_tags([str(t) for t in doc.get("tags") or []])
    if not isinstance(doc.get("falsepositives"), list) or not doc.get("falsepositives"):
        out.append("falsepositives must be a non-empty list")
    if len(str(doc.get("title", ""))) > 110:
        out.append("title longer than 110 characters")
    if not NAME.fullmatch(Path(path).name):
        out.append("file name must be lower case with underscores")
    try:
        E.source_of({k: str(v).lower() for k, v in (doc.get("logsource") or {}).items()})
    except E.UnknownSource as e:
        out.append(f"logsource: {e}")
    return out


def check(root: str | Path) -> tuple[list[Finding], list[TestResult], list[Rule]]:
    """Lint every rule under `root` and run its tests; returns the findings, the test results and the rules."""
    root = Path(root)
    findings: list[Finding] = []
    results: list[TestResult] = []
    rules: list[Rule] = []
    ids: dict[str, str] = {}
    titles: dict[str, str] = {}
    for f in sorted(p for p in root.rglob("*.yml") if not p.name.endswith(".test.yml")):
        rel = f.relative_to(root).as_posix()
        text = f.read_text(encoding="utf-8")
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as e:
            findings.append(Finding(rel, f"YAML: {e}"))
            continue
        findings += [Finding(rel, m) for m in lint_doc(doc, rel)]
        if not isinstance(doc, dict):
            continue
        for key, seen, what in (("id", ids, "id"), ("title", titles, "title")):
            v = str(doc.get(key, ""))
            if v in seen:
                findings.append(Finding(rel, f"same {what} as {seen[v]}"))
            seen[v] = rel
        try:
            rule = load_text(text, rel)[0].compile()
        except Exception as e:  # any reason the evaluator refuses the rule is a finding
            findings.append(Finding(rel, f"evaluator: {type(e).__name__}: {e}"))
            continue
        rules.append(rule)
        try:
            sql = R.to_sql(rule)
        except R.Refused as e:
            findings.append(Finding(rel, f"pySigma: {e}"))
            sql = []
        res = TestResult(rel, rule.title, rule.techniques, rule.level)
        results.append(res)
        tf = f.with_name(f.name[: -len(".yml")] + ".test.yml")
        if not tf.exists():
            findings.append(Finding(rel, "no test file"))
            continue
        tests = yaml.safe_load(tf.read_text(encoding="utf-8")) or {}
        pos, neg = tests.get("match") or [], tests.get("nomatch") or []
        if not pos or not neg:
            findings.append(Finding(rel, "tests need at least one event that matches and one that does not"))
        src = E.source_of(rule.logsource)
        evs = [E.alias(dict(e)) for e in pos + neg]
        want = [True] * len(pos) + [False] * len(neg)
        own = [E.in_source(e, src) and rule.matches(e) for e in evs]
        ref_rows = R.Table([e for e in evs if E.in_source(e, src)], R.fields_of(rule)).match(sql) if sql else set()
        inside = [i for i, e in enumerate(evs) if E.in_source(e, src)]
        ref = [False] * len(evs)
        for j in ref_rows:
            ref[inside[j]] = True
        for i, (w, a, b) in enumerate(zip(want, own, ref, strict=True)):
            res.cases += 1
            kind = "match" if w else "nomatch"
            if a != w:
                res.failures.append(f"{kind} case {i + 1 if w else i + 1 - len(pos)}: evaluator says {a}")
            if sql and b != w:
                res.failures.append(f"{kind} case {i + 1 if w else i + 1 - len(pos)}: pySigma says {b}")
    return findings, results, rules
