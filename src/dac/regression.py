"""SigmaHQ's regression data: for some rules the repository keeps the real event that the rule must find (as an EVTX
and as JSON) and how many matches it expects. Both evaluators are checked against it."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from . import events as E
from . import reference as R
from .sigma import load_dir


def _as_expected(found: int, expected: int | None) -> bool:
    """The expected number of matches, or at least one when the sample does not say how many."""
    return found == expected if expected is not None else found >= 1


def regression(sigma_root: str | Path, product: str = "windows") -> dict[str, Any]:
    root = Path(sigma_root)
    rules, skipped = load_dir(root / "rules" / product)
    by_id = {r.id: r for r in rules}
    rows: list[dict[str, Any]] = []
    for info in sorted((root / "regression_data" / "rules" / product).rglob("info.yml")):
        doc = yaml.safe_load(info.read_text(encoding="utf-8")) or {}
        tests = doc.get("regression_tests_info") or [{}]
        expected = tests[0].get("match_count")
        for meta in doc.get("rule_metadata") or []:
            rid = str(meta.get("id"))
            row: dict[str, Any] = {
                "sample": info.parent.relative_to(root / "regression_data").as_posix(),
                "id": rid,
                "expected": expected,
            }
            rows.append(row)
            rule = by_id.get(rid)
            if rule is None:
                row["status"] = "rule not found"
                continue
            row["title"] = rule.title
            evs: list[dict[str, Any]] = []
            for j in sorted(info.parent.glob("*.json")):
                evs += list(E.parse_text(j.read_text(encoding="utf-8", errors="replace")))
            if not evs:
                row["status"] = "no JSON sample"
                continue
            try:
                src = E.source_of(rule.logsource)
                sel = [e for e in evs if E.in_source(e, src)]
            except E.UnknownSource:
                sel = evs
            row["events"] = len(evs)
            row["own"] = sum(rule.matches(e) for e in sel)
            try:
                row["reference"] = len(R.Table([dict(e) for e in sel], R.fields_of(rule)).match(R.to_sql(rule)))
            except R.Refused as e:
                row["reference"] = None
                row["refused"] = str(e)
            row["own_ok"] = _as_expected(row["own"], expected)
            row["reference_ok"] = row["reference"] is not None and _as_expected(row["reference"], expected)
            row["status"] = "checked"
    checked = [r for r in rows if r.get("status") == "checked"]
    return {
        "kind": "regression",
        "product": product,
        "rules": len(rules),
        "skipped": len(skipped),
        "samples": len(rows),
        "no_json": sum(r.get("status") == "no JSON sample" for r in rows),
        "not_found": sum(r.get("status") == "rule not found" for r in rows),
        "checked": len(checked),
        "with_count": sum(r["expected"] is not None for r in checked),
        "own_ok": sum(r["own_ok"] for r in checked),
        "reference_ok": sum(r["reference_ok"] for r in checked),
        "same": sum(r["own"] == r["reference"] for r in checked),
        "failures": [r for r in checked if not (r["own_ok"] and r["reference_ok"])],
    }
