"""Security-Datasets (OTRF): the metadata that says which ATT&CK techniques each recorded attack shows, and the
archive of host events that goes with it."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from . import attack as A


@dataclass(frozen=True)
class Dataset:
    id: str
    title: str
    archive: str  # file name of the host-events archive
    techniques: tuple[str, ...]  # T1003 or T1003.001


def techniques_of(doc: dict[str, Any]) -> tuple[str, ...]:
    out: set[str] = set()
    for m in doc.get("attack_mappings") or []:
        t = str(m.get("technique", "")).strip().upper()
        if not t.startswith("T"):
            continue
        sub = m.get("sub-technique")
        out.add(f"{t}.{int(sub):03d}" if sub not in (None, "") else t)
    return tuple(sorted(out))


def load_metadata(folder: str | Path) -> dict[str, Dataset]:
    """Host archive file name -> dataset, for every Windows metadata file in `folder` that names a host archive."""
    out: dict[str, Dataset] = {}
    for f in sorted(Path(folder).glob("*.yaml")):
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict) or "Windows" not in (doc.get("platform") or []):
            continue
        for fl in doc.get("files") or []:
            if isinstance(fl, dict) and str(fl.get("type", "")).lower() == "host":
                name = str(fl.get("link", "")).rsplit("/", 1)[-1]
                if name:
                    out[name] = Dataset(str(doc.get("id", f.stem)), str(doc.get("title", "")), name, techniques_of(doc))
    return out


def related(rule_techniques: list[str], dataset_techniques: tuple[str, ...]) -> bool:
    """A rule's technique counts for a dataset's when they are the same technique, or one is a sub-technique of the
    other (T1003 and T1003.001), after both are brought to today's ATT&CK IDs (T1562.002 is T1685.001 since ATT&CK 19).
    """
    for a in map(A.current, rule_techniques):
        for b in map(A.current, dataset_techniques):
            if a == b or (a.split(".")[0] == b.split(".")[0] and ("." not in a or "." not in b)):
                return True
    return False


def host_archives(root: str | Path) -> list[Path]:
    """The host-event archives under a Security-Datasets checkout (atomic/windows/*/host/*), sorted."""
    root = Path(root)
    return sorted(
        p for p in root.rglob("*") if p.is_file() and p.parent.name == "host" and p.name.endswith((".zip", ".tar.gz"))
    )
