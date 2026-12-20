"""MITRE ATT&CK Enterprise as dac needs it: which tactics and techniques exist, and which IDs were revoked and by what.

ATT&CK renumbers. Version 19 split Defense Evasion into Stealth and Defense Impairment and moved Impair Defenses
(T1562) and Clear Windows Event Logs (T1070.001) to T1685, so a dataset labelled years ago with T1562.002 and a rule
tagged today with T1685.001 describe the same behaviour. `current` follows the revocations, so both sides are compared
in today's IDs. The data comes from MITRE's STIX bundle (`tools/make_attack.py`).
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any


@cache
def data() -> dict[str, Any]:
    with (Path(__file__).parent / "attack.json").open(encoding="utf-8") as f:
        doc: dict[str, Any] = json.load(f)
    return doc


def version() -> str:
    return str(data()["version"])


def tactics() -> set[str]:
    return set(data()["tactics"])


def current(technique: str) -> str:
    """Today's ID for a technique: itself, or what replaced it when it was revoked (following chains)."""
    revoked: dict[str, str] = data()["revoked"]
    seen = {technique}
    while technique in revoked:
        technique = revoked[technique]
        if technique in seen:  # pragma: no cover - not in MITRE's data; guards against a loop
            break
        seen.add(technique)
    return technique


def problem(technique: str) -> str | None:
    """Why a technique ID should not be used in a new rule (None: it is fine)."""
    d = data()
    if technique in d["techniques"]:
        return None
    if technique in d["revoked"]:
        return f"{technique} was revoked in ATT&CK, use {current(technique)}"
    if technique in d["deprecated"]:
        return f"{technique} is deprecated in ATT&CK"
    return f"{technique} is not an ATT&CK Enterprise technique"


def tactics_of(technique: str) -> list[str]:
    entry = data()["techniques"].get(technique)
    return list(entry[1]) if entry else []


def name_of(technique: str) -> str:
    entry = data()["techniques"].get(technique)
    return str(entry[0]) if entry else technique
