"""The README and docs quote measured results: every number here is checked against the JSON in docs/results."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from dac import __version__, report
from dac.analysis import summary_lines

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
RESULTS = DOCS / "results"
README = (ROOT / "README.md").read_text(encoding="utf-8")
ANALYSIS = (DOCS / "analysis.md").read_text(encoding="utf-8")


def result(name: str) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads((RESULTS / f"{name}.json").read_text(encoding="utf-8"))
    return doc


@pytest.mark.parametrize("name", ["pack", "regression", "hunt", "bench"])
def test_reports_are_rendered_from_their_json(name: str) -> None:
    render = {
        "pack": report.render_pack,
        "regression": report.render_regression,
        "hunt": report.render_hunt,
        "bench": report.render_bench,
    }[name]
    assert render(result(name)) == (RESULTS / f"{name}.md").read_text(encoding="utf-8")


def test_readme_output_matches_the_results() -> None:
    p, r, b = result("pack"), result("regression"), result("bench")
    lines = [
        f"{len(p['results'])} rules, {p['cases']} test events, {p['failures']} failed, {len(p['findings'])} findings, "
        f"{len(p['techniques'])} ATT&CK techniques",
        f"{r['rules']:,} rules, {r['checked']} regression samples checked: as expected {r['own_ok']} here, "
        f"{r['reference_ok']} with pySigma; same count {r['same']}",
        *summary_lines(result("hunt")),
    ]
    f = b["fuzz"]
    lines.append(
        f"{f['rules']:,} random rules over {f['events']} random events (seed {f['seed']}): {f['compared']:,} rules "
        f"compared, {f['pairs']:,} rule-event pairs, {f['matches']:,} matches, {f['disagreements']} disagreements."
    )
    for line in lines:
        assert line in README, line
    bench_rows = [x for x in (RESULTS / "bench.md").read_text(encoding="utf-8").splitlines() if x.startswith("| 1")]
    bench_rows += [x for x in (RESULTS / "bench.md").read_text(encoding="utf-8").splitlines() if x.startswith("| 5")]
    assert len(bench_rows) == 4
    for row in bench_rows:
        assert row in README, row


def test_quoted_detection_and_agreement() -> None:
    h = result("hunt")
    sets = h["sets"]
    pack, sigma = sets["pack"], sets["sigmahq-r2026-07-01"]
    for s in (pack, sigma):
        share = f"{s['detected']} of {s['with_metadata']} ({100 * s['detected'] / s['with_metadata']:.1f}%)"
        assert share in README
        assert f"{s['detected']} ({100 * s['detected'] / s['with_metadata']:.1f}%)" in ANALYSIS
        a = s["agreement"]
        assert a["identical"] == a["pairs"] and a["own_matches"] == a["reference_matches"]
    for folder, row in pack["by_tactic"].items():
        other = sigma["by_tactic"][folder]
        line = f"| {folder.replace('_', ' ')} | {row['datasets']} | {row['detected']} | {other['detected']} |"
        assert line in ANALYSIS, line
    assert h["datasets"]["relabelled"] == {"T1562.002": "T1685.001", "T1562.004": "T1686"}
    assert f"{h['datasets']['events']:,} events" in README
    assert f"in {report.duration(h['elapsed_s'])} with {h['workers']} processes" in (RESULTS / "hunt.md").read_text(
        encoding="utf-8"
    )
    assert f"took {report.duration(h['elapsed_s'])} with {h['workers']} processes".replace("min", "minutes") in README


def test_links_point_to_files() -> None:
    for page in [ROOT / "README.md", *DOCS.glob("*.md")]:
        text = page.read_text(encoding="utf-8")
        for target in re.findall(r"\]\(([^)#]+)\)", text):
            if target.startswith(("http://", "https://")):
                continue
            assert (page.parent / target).exists(), f"{page.name}: {target}"


def test_figure_and_versions() -> None:
    assert (DOCS / "hunt.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    assert f"## [{__version__}]" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for name in ("pack", "regression", "hunt", "bench"):
        doc = result(name)
        assert doc.get("version", __version__) == __version__
