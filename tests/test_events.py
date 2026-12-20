"""Reading events in every supported shape, and which events a log source covers."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from dac import events as E

from .conftest import SYSMON


def test_json_lines_array_and_single_document() -> None:
    lines = '{"Channel": "Security", "EventID": 4688, "NewProcessName": "C:\\\\a.exe"}\n\nnot json\n{"channel": "x", "SourceName": "y"}\n[1]\n'
    evs = list(E.parse_text(lines))
    assert len(evs) == 2
    assert evs[0]["Image"] == "C:\\a.exe" and "ParentImage" not in evs[0]  # 4688 gets the Sysmon names
    assert evs[1]["Channel"] == "x" and evs[1]["Provider_Name"] == "y"
    assert [e["a"] for e in E.parse_text('[{"a": 1}, 2, {"a": 3}]')] == [1, 3]
    assert list(E.parse_text('{"a": 1}')) == [{"a": 1}]
    assert list(E.parse_text("   ")) == []
    assert list(E.parse_text('{"a": broken')) == []


def test_evtx_shaped_json() -> None:
    doc = {
        "Event": {
            "System": {
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}},
                "EventID": 1,
                "Channel": SYSMON,
                "Computer": "ws1",
                "Correlation": {"x": 1},
            },
            "EventData": {"Image": "C:\\x.exe", "#attributes": {"a": 1}},
            "UserData": {"LogFileCleared": {"SubjectUserName": "bob", "#attributes": {}}},
        }
    }
    (e,) = E.parse_text(json.dumps(doc))
    assert e == {
        "Provider_Name": "Microsoft-Windows-Sysmon",
        "EventID": 1,
        "Channel": SYSMON,
        "Computer": "ws1",
        "Image": "C:\\x.exe",
        "SubjectUserName": "bob",
    }
    (e2,) = E.parse_text(
        json.dumps(
            {
                "Event": {
                    "System": {"EventID": {"#text": "4688"}, "Channel": "Security"},
                    "EventData": {"NewProcessName": "n.exe", "ParentProcessName": "p.exe"},
                }
            }
        )
    )
    assert e2["EventID"] == "4688" and e2["Image"] == "n.exe" and e2["ParentImage"] == "p.exe"


def test_archives_and_folders(tmp_path: Path) -> None:
    line = json.dumps({"Channel": SYSMON, "EventID": 1, "Image": "a"}) + "\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("b/x.json", line * 2)
        z.writestr("readme.txt", "ignored")
        z.writestr("dir/", "")
    (tmp_path / "d.zip").write_bytes(buf.getvalue())
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w:gz") as t:
        data = line.encode()
        info = tarfile.TarInfo("y.json")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
        t.addfile(tarfile.TarInfo("sub"), None)
    (tmp_path / "e.tar.gz").write_bytes(tbuf.getvalue())
    (tmp_path / "f.jsonl").write_text(line, encoding="utf-8")
    assert len(list(E.read_path(tmp_path))) == 4
    assert len(list(E.read_path(tmp_path / "d.zip"))) == 2


def test_log_sources() -> None:
    pc = E.source_of({"product": "windows", "category": "process_creation"})
    assert pc.key() == f"{SYSMON}#1 | Security#4688"
    assert E.in_source({"Channel": SYSMON, "EventID": "1"}, pc)
    assert E.in_source({"Channel": "security", "EventID": 4688}, pc)  # channel names ignore case
    assert not E.in_source({"Channel": SYSMON, "EventID": 3}, pc)
    assert not E.in_source({"Channel": SYSMON, "EventID": "x"}, pc)
    sec = E.source_of({"product": "windows", "service": "security"})
    assert E.in_source({"Channel": "Security", "EventID": 1}, sec) and not E.in_source({"EventID": 1}, sec)
    for ls, msg in [
        ({"product": "linux", "category": "process_creation"}, "not Windows"),
        ({"product": "windows", "category": "nope"}, "category 'nope'"),
        ({"product": "windows", "service": "nope"}, "service 'nope'"),
        ({"product": "windows"}, "neither"),
    ]:
        with pytest.raises(E.UnknownSource, match=msg):
            E.source_of(ls)
