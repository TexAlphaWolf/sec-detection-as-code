"""The rule pack: lint findings, tests through both evaluators, and the pack in the repository."""

from __future__ import annotations

from pathlib import Path

import yaml

from dac import pack

ROOT = Path(__file__).resolve().parent.parent

GOOD = {
    "title": "Whoami run",
    "id": "5b0f3e7e-2a1d-4c3b-9d8e-0f1a2b3c4d5e",
    "status": "test",
    "description": "d",
    "author": "a",
    "date": "2026-12-18",
    "tags": ["attack.discovery", "attack.t1033"],
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {"sel": {"Image|endswith": "\\whoami.exe"}, "condition": "sel"},
    "falsepositives": ["admins"],
    "level": "low",
}
TESTS = {
    "match": [
        {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Image": "C:\\Windows\\System32\\whoami.exe"}
    ],
    "nomatch": [{"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Image": "C:\\x.exe"}],
}


def write(folder: Path, name: str, rule: object, tests: object | None = TESTS) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.yml").write_text(yaml.safe_dump(rule), encoding="utf-8")
    if tests is not None:
        (folder / f"{name}.test.yml").write_text(yaml.safe_dump(tests), encoding="utf-8")


def test_the_repository_pack_is_clean() -> None:
    findings, results, rules = pack.check(ROOT / "rules")
    assert findings == [] and all(not r.failures for r in results)
    assert len(rules) == len(results) == 25 and sum(r.cases for r in results) == 64
    assert len({t for r in results for t in r.techniques}) == 23


def test_a_good_rule(tmp_path: Path) -> None:
    write(tmp_path, "whoami", GOOD)
    findings, results, _ = pack.check(tmp_path)
    assert findings == [] and results[0].cases == 2 and results[0].failures == []


def test_lint_findings(tmp_path: Path) -> None:
    bad = dict(
        GOOD,
        id="not-a-uuid",
        status="new",
        level="urgent",
        date="18/12/2026",
        tags=["attack.t1033", "attack.nothing", "foo"],
        falsepositives=[],
        title="x" * 111,
    )
    del bad["author"]
    bad["logsource"] = {"product": "linux"}
    msgs = pack.lint_doc(bad, "Bad-Name.yml")
    for needle in [
        "missing 'author'",
        "not a UUID",
        "status",
        "level",
        "date",
        "'attack.nothing' is not an ATT&CK 20.1 tactic",
        "'foo' is not",
        "falsepositives",
        "longer than 110",
        "file name",
        "logsource",
        "no ATT&CK tactic",
    ]:
        assert any(needle in m for m in msgs), needle
    assert pack.lint_doc([1], "x.yml") == ["not a YAML map"]
    v1 = dict(GOOD, id="5b0f3e7e-2a1d-1c3b-9d8e-0f1a2b3c4d5e", tags=["attack.discovery"])
    msgs = pack.lint_doc(v1, "a.yml")
    assert "id is not a lower-case UUID version 4" in msgs and "no ATT&CK technique tag" in msgs


def test_attack_tags_follow_the_current_matrix() -> None:
    assert pack.lint_tags(["attack.credential-access", "attack.t1003.001"]) == []
    assert pack.lint_tags(["attack.defense-evasion", "attack.t1070.001"]) == [
        "tag 'attack.defense-evasion' is not an ATT&CK 20.1 tactic",
        "no ATT&CK tactic tag",
        "T1070.001 was revoked in ATT&CK, use T1685.005",
    ]
    assert pack.lint_tags(["attack.impact", "attack.t1003"]) == [
        "T1003 belongs to credential-access, not to the rule's tactics"
    ]
    assert pack.lint_tags(["attack.execution", "attack.t1064"]) == ["T1064 is deprecated in ATT&CK"]
    assert pack.lint_tags(["attack.execution", "attack.t9999"]) == ["T9999 is not an ATT&CK Enterprise technique"]


def test_test_failures_and_missing_tests(tmp_path: Path) -> None:
    wrong = {"match": TESTS["nomatch"], "nomatch": TESTS["match"]}
    write(tmp_path, "a_wrong", GOOD, wrong)
    write(tmp_path, "b_untested", dict(GOOD, id="6b0f3e7e-2a1d-4c3b-9d8e-0f1a2b3c4d5e", title="other"), None)
    write(tmp_path, "c_dup", dict(GOOD, title="third"), {"match": TESTS["match"]})
    (tmp_path / "d_broken.yml").write_text("a: [\n", encoding="utf-8")
    write(
        tmp_path,
        "e_badcond",
        dict(
            GOOD,
            id="7b0f3e7e-2a1d-4c3b-9d8e-0f1a2b3c4d5e",
            title="fifth",
            detection={"sel": {"a": 1}, "condition": "nope"},
        ),
        None,
    )
    findings, results, _ = pack.check(tmp_path)
    text = [f"{f.path}: {f.message}" for f in findings]
    assert any("b_untested.yml: no test file" in t for t in text)
    assert any("c_dup.yml: same id as a_wrong.yml" in t for t in text)
    assert any("c_dup.yml: tests need" in t for t in text)
    assert any("d_broken.yml: YAML" in t for t in text)
    assert any("e_badcond.yml: evaluator: ConditionError" in t for t in text)
    failures = results[0].failures
    assert "match case 1: evaluator says False" in failures and "match case 1: pySigma says False" in failures
    assert "nomatch case 1: evaluator says True" in failures
