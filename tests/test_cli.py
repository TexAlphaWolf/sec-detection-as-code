"""The command line, end to end."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dac import cli, report

ROOT = Path(__file__).resolve().parent.parent


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = cli.main(list(args))
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def test_check(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, out, _ = run(capsys, "check", str(ROOT / "rules"), "--out", str(tmp_path))
    assert code == 0 and out.startswith("25 rules, 64 test events, 0 failed, 0 findings, 23 ATT&CK techniques")
    doc = json.loads((tmp_path / "pack.json").read_text(encoding="utf-8"))
    assert (tmp_path / "pack.md").read_text(encoding="utf-8") == report.render_pack(doc)
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "x.yml").write_text("title: x\ndetection: {sel: {A: 1}, condition: sel}\n", encoding="utf-8")
    code, out, _ = run(capsys, "check", str(tmp_path / "bad"))
    assert code == 1 and "x.yml: missing 'id'" in out


def test_demo_hunt_render(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, out, _ = run(capsys, "demo", str(tmp_path / "d"))
    assert code == 0 and "5 invented attacks, 37 events" in out
    args = [
        "hunt",
        "--rules",
        f"pack={ROOT / 'rules'}",
        "--data",
        str(tmp_path / "d" / "atomic" / "windows"),
        "--metadata",
        str(tmp_path / "d" / "atomic" / "_metadata"),
    ]
    code, out, err = run(capsys, *args, "--reference", "--name", "demo", "--out", str(tmp_path / "r"))
    assert (
        code == 0
        and "7 fired, 7 alerts in 4 datasets; detected 4 of 5 recorded attacks" in out
        and "5 of 5 datasets" in err
    )
    rep = json.loads((tmp_path / "r" / "hunt.json").read_text(encoding="utf-8"))
    md = (tmp_path / "r" / "hunt.md").read_text(encoding="utf-8")
    assert md == report.render_hunt(rep) and (tmp_path / "r" / "hunt.png").stat().st_size > 10_000
    code, again, _ = run(capsys, "render", str(tmp_path / "r" / "hunt.json"))
    assert code == 0 and again == md
    code, _, _ = run(capsys, *args, "--limit", "2")
    assert code == 0
    for bad, msg in [
        (["hunt", "--rules", "pack", "--data", str(tmp_path)], "name=folder"),
        (["hunt", "--rules", "pack=/nope", "--data", str(tmp_path)], "no such folder"),
        (["hunt", "--rules", f"pack={ROOT / 'rules'}", "--data", str(tmp_path / "nope")], "no such folder"),
        (["hunt", "--rules", f"pack={ROOT / 'rules'}", "--data", str(tmp_path / "r")], "no host archives"),
    ]:
        code, _, err = run(capsys, *bad)
        assert code == 2 and msg in err, bad


def test_scan(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    run(capsys, "demo", str(tmp_path / "d"))
    code, out, err = run(capsys, "scan", "--rules", str(ROOT / "rules"), str(tmp_path / "d"))
    alerts = [json.loads(line) for line in out.splitlines()]
    assert code == 0 and len(alerts) == 7 and "7 alerts from 7 rules" in err
    assert {a["rule"] for a in alerts} >= {"LSASS dump through comsvcs.dll MiniDump"}
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "x.yml").write_text("detection: {condition: 'nope'}\n", encoding="utf-8")
    code, _, err = run(
        capsys, "scan", "--rules", str(tmp_path / "rules"), str(tmp_path / "d"), "--out", str(tmp_path / "a.jsonl")
    )
    assert code == 0 and "skipped x.yml" in err and (tmp_path / "a.jsonl").read_text(encoding="utf-8") == ""


def test_regression_fuzz_bench(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, _, err = run(capsys, "regression", str(tmp_path))
    assert code == 2 and "not a SigmaHQ checkout" in err
    code, out, _ = run(capsys, "fuzz", "--rules", "50", "--events", "40")
    assert code == 0 and out.strip().endswith("0 disagreements")
    code, out, _ = run(
        capsys,
        "bench",
        "--sizes",
        "10x50",
        "--repeat",
        "1",
        "--fuzz-rules",
        "30",
        "--fuzz-events",
        "30",
        "--out",
        str(tmp_path / "b"),
    )
    b = json.loads((tmp_path / "b" / "bench.json").read_text(encoding="utf-8"))
    assert (
        code == 0
        and [s["what"] for s in b["steps"]] == ["dac (Python)", "pySigma SQLite (table and queries)"]
        and b["fuzz"]["disagreements"] == 0
    )
    assert (tmp_path / "b" / "bench.md").read_text(encoding="utf-8") == report.render_bench(b)
    code, _, err = run(capsys, "bench", "--sizes", "ten")
    assert code == 2 and "RULESxEVENTS" in err
    (tmp_path / "x.json").write_text('{"kind": "other"}', encoding="utf-8")
    code, _, err = run(capsys, "render", str(tmp_path / "x.json"), "-o", str(tmp_path / "x.md"))
    assert code == 2 and "not a result" in err


def test_regression_command(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    (tmp_path / "rules" / "windows").mkdir(parents=True)
    (tmp_path / "regression_data" / "rules" / "windows").mkdir(parents=True)
    code, out, _ = run(capsys, "regression", str(tmp_path), "--out", str(tmp_path / "o"))
    assert code == 0 and "0 regression samples checked" in out
    doc = json.loads((tmp_path / "o" / "regression.json").read_text(encoding="utf-8"))
    assert (tmp_path / "o" / "regression.md").read_text(encoding="utf-8") == report.render_regression(doc)
    doc["failures"] = [{"title": "t", "expected": 1, "own": 0, "reference": 0}]
    assert "## Not as expected" in report.render_regression(doc)


def test_version_and_clean(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert "dac 1.0.0" in capsys.readouterr().out
    assert report.clean("a|b\nc") == "a\\|b\\x0ac" and report.pct(1, 0) == "n/a" and report.duration(200) == "3.3 min"
    assert "## Findings" in report.render_pack(
        {
            "rules": 1,
            "cases": 0,
            "failures": 0,
            "findings": [{"path": "p", "message": "m"}],
            "techniques": [],
            "results": [],
        }
    )
