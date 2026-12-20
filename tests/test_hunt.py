"""Rule sets over a small tree shaped like Security-Datasets; SigmaHQ-shaped regression data; the summary."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest
import yaml

from dac import analysis, datasets, hunt, regression

from .conftest import SYSMON

ROOT = Path(__file__).resolve().parent.parent
LSASS = {
    "Channel": SYSMON,
    "EventID": 10,
    "SourceImage": "C:\\Users\\a\\m.exe",
    "TargetImage": "C:\\Windows\\system32\\lsass.exe",
    "GrantedAccess": "0x1010",
}
NOISE = {
    "Channel": SYSMON,
    "EventID": 1,
    "Image": "C:\\Windows\\System32\\certutil.exe",
    "CommandLine": "certutil -urlcache -f http://x/a a",
}


def archive(path: Path, events: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(path.stem + ".json", "".join(json.dumps(e) + "\n" for e in events))
    path.write_bytes(buf.getvalue())


@pytest.fixture
def otrf(tmp_path: Path) -> Path:
    w = tmp_path / "atomic" / "windows"
    archive(w / "credential_access" / "host" / "dump.zip", [LSASS, NOISE, {"Channel": "Security", "EventID": 4624}])
    archive(w / "execution" / "host" / "other.zip", [NOISE])
    archive(w / "execution" / "host" / "empty.zip", [])
    archive(w / "execution" / "network" / "net.zip", [NOISE])  # not a host archive
    meta = tmp_path / "atomic" / "_metadata"
    meta.mkdir(parents=True)
    for i, (name, tech, sub) in enumerate(
        [("dump", "T1003", "001"), ("other", "T1059", None), ("empty", "T1003", None)]
    ):
        doc = {
            "id": f"SDWIN-{i}",
            "title": name,
            "platform": ["Windows"],
            "attack_mappings": [{"technique": tech, "sub-technique": sub}],
            "files": [
                {"type": "Host", "link": f"https://x/{name}.zip"},
                {"type": "Network", "link": f"https://x/n{name}.zip"},
            ],
        }
        (meta / f"SDWIN-{i}.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    (meta / "SDLIN-1.yaml").write_text(yaml.safe_dump({"platform": ["Linux"]}), encoding="utf-8")
    (meta / "broken.yaml").write_text("a: [\n", encoding="utf-8")
    return tmp_path


def test_metadata_and_related_techniques(otrf: Path) -> None:
    meta = datasets.load_metadata(otrf / "atomic" / "_metadata")
    assert sorted(meta) == ["dump.zip", "empty.zip", "other.zip"]
    assert meta["dump.zip"].techniques == ("T1003.001",)
    assert [p.name for p in datasets.host_archives(otrf)] == ["dump.zip", "empty.zip", "other.zip"]
    assert datasets.related(["T1003"], ("T1003.001",)) and datasets.related(["T1003.001"], ("T1003",))
    assert not datasets.related(["T1003.002"], ("T1003.001",)) and not datasets.related([], ("T1003",))
    # labels revoked since the dataset was recorded are compared in today's IDs
    assert datasets.related(["T1685.001"], ("T1562.002",)) and datasets.related(["T1685"], ("T1562.002",))
    assert not datasets.related(["T1685.005"], ("T1562.002",))
    assert datasets.techniques_of(
        {"attack_mappings": [{"technique": "x"}, {"technique": "t1059", "sub-technique": "1"}]}
    ) == ("T1059.001",)


@pytest.mark.parametrize("workers", [1, 2])
def test_hunt_with_both_evaluators(otrf: Path, workers: int) -> None:
    sets = [hunt.RuleSet("pack", str(ROOT / "rules"))]
    h = hunt.hunt(sets, otrf / "atomic" / "windows", otrf / "atomic" / "_metadata", reference=True, workers=workers)
    rep = analysis.summarise(h, {"data": "mini", "rules": {"pack": "rules"}})
    d, s = rep["datasets"], rep["sets"]["pack"]
    assert (d["archives"], d["with_events"], d["events"], d["with_metadata"], d["techniques"]) == (3, 2, 4, 2, 2)
    assert s["alerts"] == 3 and s["rules_fired"] == 2 and s["datasets_with_alerts"] == 2
    assert (
        s["detected"] == 1 and s["with_metadata"] == 2
    )  # the LSASS dump is found by an LSASS rule; certutil is not T1059
    assert s["by_tactic"] == {
        "credential_access": {"detected": 1, "datasets": 1},
        "execution": {"detected": 0, "datasets": 1},
    }
    assert s["noisy"][0]["title"] == "File downloaded with certutil" and s["noisy"][0]["datasets"] == 2
    assert s["agreement"] == {
        "pairs": 3,
        "identical": 3,
        "own_matches": 3,
        "reference_matches": 3,
        "differing_rules": [],
    }
    assert s["rules"]["loaded"] == 25 and s["rules"]["refused"] == 0 and s["errors"] == 0
    rows = {r["archive"]: r for r in s["per_dataset"]}
    assert rows["dump.zip"]["by"] == ["LSASS memory opened for reading by an unexpected process"]
    lines = analysis.summary_lines(rep)
    assert "detected 1 of 2 recorded attacks" in lines[1] and "same matches on 3 of 3" in lines[2]


def test_regression_shape(tmp_path: Path) -> None:
    rule = {
        "title": "R",
        "id": "8b0f3e7e-2a1d-4c3b-9d8e-0f1a2b3c4d5e",
        "logsource": {"product": "windows", "category": "process_access"},
        "detection": {"sel": {"TargetImage|endswith": "\\lsass.exe"}, "condition": "sel"},
    }
    (tmp_path / "rules" / "windows").mkdir(parents=True)
    (tmp_path / "rules" / "windows" / "r.yml").write_text(yaml.safe_dump(rule), encoding="utf-8")
    base = tmp_path / "regression_data" / "rules" / "windows"
    for name, rid, count, events in [
        ("ok", rule["id"], 1, [LSASS]),
        ("none", rule["id"], None, [LSASS, LSASS]),
        ("wrong", rule["id"], 2, [LSASS]),
        ("nojson", rule["id"], 1, None),
        ("missing", "9b0f3e7e-2a1d-4c3b-9d8e-0f1a2b3c4d5e", 1, [LSASS]),
    ]:
        d = base / name
        d.mkdir(parents=True)
        (d / "info.yml").write_text(
            yaml.safe_dump({"rule_metadata": [{"id": rid}], "regression_tests_info": [{"match_count": count}]}),
            encoding="utf-8",
        )
        if events is not None:
            (d / "a.json").write_text(
                json.dumps(
                    [
                        {
                            "Event": {
                                "System": {"Channel": SYSMON, "EventID": 10},
                                "EventData": {k: v for k, v in e.items() if k not in ("Channel", "EventID")},
                            }
                        }
                        for e in events
                    ]
                ),
                encoding="utf-8",
            )
    r = regression.regression(tmp_path)
    assert (r["samples"], r["no_json"], r["not_found"], r["checked"], r["with_count"]) == (5, 1, 1, 3, 2)
    assert (r["own_ok"], r["reference_ok"], r["same"]) == (2, 2, 3)
    assert [f["sample"] for f in r["failures"]] == ["rules/windows/wrong"]
