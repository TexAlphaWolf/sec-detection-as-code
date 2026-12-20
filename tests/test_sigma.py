"""Sigma's matching rules, one by one, on events whose answer is known; every case also through pySigma."""

from __future__ import annotations

import base64
from typing import Any

import pytest

from dac import condition as C
from dac import sigma as S

from .conftest import make_rule, verdicts

IMG = "C:\\Windows\\System32\\cmd.exe"


def one(detection: dict[str, Any], event: dict[str, Any]) -> bool:
    return verdicts(detection, [event])[0]


@pytest.mark.parametrize(
    ("item", "value", "want"),
    [
        ({"Image": IMG}, IMG, True),
        ({"Image": IMG}, IMG.upper(), True),  # case does not matter
        ({"Image": IMG}, IMG + " ", False),  # equality is the whole value
        ({"Image": "*\\cmd.exe"}, IMG, True),
        ({"Image": "C:\\Windows\\*\\cmd.exe"}, IMG, False),  # \* is an escaped star, not a backslash and a wildcard
        ({"Image": "C:\\Windows\\\\*\\cmd.exe"}, IMG, True),  # \\* is a backslash and a wildcard
        ({"Image": "C:\\Windows\\System3?\\cmd.exe"}, IMG, True),
        ({"Image": "C:\\Windows\\System3?\\cmd.exe"}, "C:\\Windows\\System\\cmd.exe", False),
        ({"Image|endswith": "\\CMD.EXE"}, IMG, True),
        ({"Image|startswith": "c:\\windows"}, IMG, True),
        ({"Image|contains": "system32"}, IMG, True),
        ({"Image|contains": "system64"}, IMG, False),
        ({"Image|endswith|cased": "\\CMD.EXE"}, IMG, False),
        ({"Image|endswith|cased": "\\cmd.exe"}, IMG, True),
        ({"Image|contains": "\\*"}, "a*b", True),  # an escaped star is a star
        ({"Image|contains": "\\*"}, "ab", False),
        ({"Image": "a\\*b"}, "a*b", True),
        ({"Image": "50%"}, "50%", True),  # SQL wildcards are text in Sigma
        ({"Image": "50%"}, "500", False),
        ({"Image": "a_b"}, "axb", False),
        ({"Image|contains": ["notepad", "cmd"]}, IMG, True),  # a list is any of the values
        ({"Image|contains|all": ["windows", "cmd"]}, IMG, True),  # all: every value
        ({"Image|contains|all": ["windows", "notepad"]}, IMG, False),
        ({"Image|re": "System32\\\\c.d"}, IMG, True),  # a regular expression is searched anywhere
        ({"Image|re": "system32"}, IMG, False),  # and cares about case
        ({"Image|re|i": "system32"}, IMG, True),
        ({"Image|re": "^C:"}, IMG, True),
        ({"Image|exists": True}, IMG, True),
        ({"Image|exists": False}, IMG, False),
        ({"User": None}, IMG, True),  # null: the field is not there
        ({"Image": None}, IMG, False),
    ],
)
def test_values(item: dict[str, Any], value: str, want: bool) -> None:
    assert one({"sel": item, "condition": "sel"}, {"Image": value}) is want


def test_numbers_and_booleans_compare_as_text() -> None:
    assert one({"sel": {"EventID": 4688}, "condition": "sel"}, {"EventID": "4688"})
    assert one({"sel": {"EventID": 4688}, "condition": "sel"}, {"EventID": 4688})
    assert not one({"sel": {"EventID": 4688}, "condition": "sel"}, {"EventID": 46880})
    assert one({"sel": {"LogonType": 9}, "condition": "sel"}, {"LogonType": "9"})
    assert one({"sel": {"Initiated": "true"}, "condition": "sel"}, {"Initiated": True})
    assert one({"sel": {"Port|gt": 1000}, "condition": "sel"}, {"Port": "3389"})
    assert not one({"sel": {"Port|lte": 88}, "condition": "sel"}, {"Port": "443"})
    assert not one({"sel": {"Port|gte": 1}, "condition": "sel"}, {"Port": "x"})


def test_field_names_ignore_case_and_maps_need_every_field() -> None:
    ev = {"image": IMG, "CommandLine": "cmd /c whoami"}
    assert one({"sel": {"Image|endswith": "cmd.exe", "commandline|contains": "whoami"}, "condition": "sel"}, ev)
    assert not one({"sel": {"Image|endswith": "cmd.exe", "CommandLine|contains": "net user"}, "condition": "sel"}, ev)


def test_list_of_maps_and_keywords() -> None:
    det = {"sel": [{"Image|endswith": "\\notepad.exe"}, {"CommandLine|contains": "whoami"}], "condition": "sel"}
    assert verdicts(det, [{"Image": IMG, "CommandLine": "whoami"}, {"Image": IMG, "CommandLine": "dir"}]) == [
        True,
        False,
    ]
    kw = {"keywords": ["mimikatz", "sekurlsa"], "condition": "keywords"}
    assert verdicts(kw, [{"CommandLine": "x sekurlsa::logonpasswords"}, {"Image": "a"}]) == [True, False]


def test_windash_spellings() -> None:
    det = {"sel": {"CommandLine|windash|contains": " -urlcache "}, "condition": "sel"}
    evs = [{"CommandLine": f"certutil {d}urlcache x"} for d in ("-", "/", "\u2013", "\u2014", "\u2015", "+")]
    assert verdicts(det, evs) == [True, True, True, True, True, False]
    with pytest.raises(S.RuleError, match="three dashes"):
        make_rule({"sel": {"CommandLine|windash": "-a -b -c -d"}, "condition": "sel"})


def test_base64_and_wide() -> None:
    encoded = base64.b64encode("Invoke-Mimikatz".encode("utf-16le")).decode()
    for offset in range(3):
        text = base64.b64encode(b"\0" * offset + "Invoke-Mimikatz".encode("utf-16le")).decode()
        det = {"sel": {"CommandLine|wide|base64offset|contains": "Invoke-Mimikatz"}, "condition": "sel"}
        assert one(det, {"CommandLine": f"powershell -enc AAAA{text}BBBB"}), offset
    assert one(
        {"sel": {"CommandLine|base64": "whoami"}, "condition": "sel"},
        {"CommandLine": base64.b64encode(b"whoami").decode()},
    )
    assert encoded  # the plain encoding exists too
    with pytest.raises(S.RuleError, match="wildcards"):
        make_rule({"sel": {"CommandLine|base64": "who*"}, "condition": "sel"})


def test_cidr_and_fieldref() -> None:
    det = {"sel": {"DestinationIp|cidr": ["10.0.0.0/8", "fe80::/10"]}, "condition": "sel"}
    evs = [
        {"DestinationIp": "10.1.2.3"},
        {"DestinationIp": "fe80::1"},
        {"DestinationIp": "8.8.8.8"},
        {"DestinationIp": "x"},
    ]
    assert verdicts(det, evs) == [True, True, False, False]
    ref = {"sel": {"ParentImage|fieldref": "Image"}, "condition": "sel"}
    assert verdicts(
        ref, [{"Image": "a.EXE", "ParentImage": "A.exe"}, {"Image": "a", "ParentImage": "b"}, {"Image": "a"}]
    ) == [True, False, False]
    sw = {"sel": {"CommandLine|fieldref|contains": "Image"}, "condition": "sel"}
    assert verdicts(sw, [{"Image": "cmd", "CommandLine": "x cmd y"}, {"Image": "cmd", "CommandLine": "x"}]) == [
        True,
        False,
    ]


@pytest.mark.parametrize(
    ("cond", "want"),
    [
        ("a and b", [True, False, False, False]),
        ("a or b", [True, True, True, False]),
        ("a and not b", [False, False, True, False]),
        ("not a", [False, True, False, True]),
        ("1 of x_*", [True, True, True, False]),
        ("all of x_*", [True, False, False, False]),
        ("1 of them", [True, True, True, False]),
        ("all of them", [True, False, False, False]),
        ("(a or b) and not (a and b)", [False, True, True, False]),
        ("not a or b and a", [True, True, False, True]),  # and binds tighter than or
    ],
)
def test_conditions(cond: str, want: list[bool]) -> None:
    det = {
        "a": {"A": "1"},
        "b": {"B": "1"},
        "x_a": {"A": "1"},
        "x_b": {"B": "1"},
        "_hidden": {"C": "1"},
        "condition": cond,
    }
    if "of x_" not in cond and "them" not in cond:
        det = {"a": det["a"], "b": det["b"], "condition": cond}
    evs = [{"A": "1", "B": "1"}, {"A": "0", "B": "1"}, {"A": "1", "B": "0"}, {"A": "0", "B": "0"}]
    assert verdicts(det, evs) == want


def test_condition_errors() -> None:
    for text, msg in [
        ("", "empty"),
        ("a and", "too early"),
        ("(a", "not closed"),
        ("a b", "unexpected"),
        ("zzz", "unknown"),
        ("1 of y*", "matches no"),
        ("a | count() > 2", "aggregations"),
        ("and a", "unexpected"),
    ]:
        with pytest.raises(C.ConditionError, match=msg):
            C.parse(text, ["a", "b"])
    assert C.tokens("(a  or b)") == ["(", "a", "or", "b", ")"]
    assert C.names_in(C.parse("a and not (b or a)", ["a", "b"])) == {"a", "b"}


def test_rule_errors_and_unsupported() -> None:
    with pytest.raises(S.Unsupported, match="modifier 'expand'"):
        make_rule({"sel": {"Image|expand": "%x%"}, "condition": "sel"})
    for det, msg in [
        ({"sel": {}, "condition": "sel"}, "empty map"),
        ({"sel": {"Image": []}, "condition": "sel"}, "empty list"),
        ({"sel": [[1]], "condition": "sel"}, "must be a map"),
        ({"sel": {"Port|gt": "x"}, "condition": "sel"}, "needs numbers"),
    ]:
        with pytest.raises(S.RuleError, match=msg):
            make_rule(det)
    with pytest.raises(S.RuleError, match="YAML map"):
        S.rule_from_dict([1])
    with pytest.raises(S.RuleError, match="no detection"):
        S.rule_from_dict({"detection": {"sel": {}}})
    with pytest.raises(S.RuleError, match="must be text"):
        S.rule_from_dict({"detection": {"sel": {"a": 1}, "condition": [1]}})
    with pytest.raises(S.Unsupported, match="correlation"):
        S.rule_from_dict({"correlation": {}, "detection": {"condition": "x"}})
    with pytest.raises(S.Unsupported, match="action"):
        S.load_text("action: global\n---\ntitle: x\n")
    with pytest.raises(S.RuleError, match="empty"):
        S.load_text("")


def test_rule_fields_and_several_conditions() -> None:
    r = make_rule(
        {"a": {"A": "1"}, "b": {"B": "1"}, "condition": ["a", "b"]},
        tags=["attack.t1003.001", "attack.T1059", "attack.execution", "car.x"],
    )
    assert r.matches({"B": "1"}) and not r.matches({"C": "1"})
    assert r.techniques == ["T1003.001", "T1059"]
    one_kw = make_rule({"k": "mimikatz", "condition": "k"})
    assert one_kw.matches({"x": "run MIMIKATZ now"})
    assert (
        S.text_of(None) is None and S.text_of(False) == "false" and S.text_of(1.5) == "1.5" and S.text_of([1]) == "[1]"
    )


def test_load_dir(tmp_path: Any) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "good.yml").write_text(
        "title: g\nid: x\nlogsource: {product: windows}\ndetection:\n  sel: {A: 1}\n  condition: sel\n",
        encoding="utf-8",
    )
    (tmp_path / "a" / "good.test.yml").write_text("match: []\n", encoding="utf-8")
    (tmp_path / "bad.yml").write_text("detection: {sel: {A: 1}, condition: 'sel and'}\n", encoding="utf-8")
    (tmp_path / "broken.yml").write_text("a: [\n", encoding="utf-8")
    rules, skipped = S.load_dir(tmp_path)
    assert [r.path for r in rules] == ["a/good.yml"]
    assert [s[0] for s in skipped] == ["bad.yml", "broken.yml"] and "ConditionError" in skipped[0][1]
    single, _ = S.load_dir(tmp_path / "a" / "good.yml")
    assert single[0].path == "good.yml"
