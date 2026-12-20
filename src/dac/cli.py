"""dac: the command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__, report

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2


def write_json(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def cmd_check(a: argparse.Namespace) -> int:
    from . import pack

    findings, results, _rules = pack.check(a.rules)
    for f in findings:
        print(f"{f.path}: {f.message}")
    failures = [(r.path, m) for r in results for m in r.failures]
    for path, m in failures:
        print(f"{path}: {m}")
    techs = sorted({t for r in results for t in r.techniques})
    cases = sum(r.cases for r in results)
    print(
        f"{len(results)} rules, {cases} test events, {len(failures)} failed, {len(findings)} findings, {len(techs)} ATT&CK techniques"
    )
    if a.out:
        doc = {
            "kind": "pack",
            "version": __version__,
            "rules": len(results),
            "cases": cases,
            "failures": len(failures),
            "findings": [{"path": f.path, "message": f.message} for f in findings],
            "techniques": techs,
            "results": [
                {
                    "path": r.path,
                    "title": r.title,
                    "techniques": r.techniques,
                    "level": r.level,
                    "cases": r.cases,
                    "failures": r.failures,
                }
                for r in results
            ],
        }
        out = Path(a.out)
        write_json(out / "pack.json", doc)
        write_text(out / "pack.md", report.render_pack(doc))
        print(f"written: {out / 'pack.json'}, {out / 'pack.md'}")
    return EXIT_FAIL if findings or failures else EXIT_OK


def cmd_regression(a: argparse.Namespace) -> int:
    from . import regression

    if not (Path(a.sigma) / "regression_data").is_dir():
        raise ValueError(f"{a.sigma} is not a SigmaHQ checkout (no regression_data folder)")
    r = regression.regression(a.sigma, a.product)
    print(
        f"{r['rules']:,} rules, {r['checked']} regression samples checked: as expected {r['own_ok']} here, "
        f"{r['reference_ok']} with pySigma; same count {r['same']}"
    )
    if a.out:
        out = Path(a.out)
        write_json(out / "regression.json", r)
        write_text(out / "regression.md", report.render_regression(r))
        print(f"written: {out / 'regression.json'}, {out / 'regression.md'}")
    return EXIT_OK if r["own_ok"] == r["checked"] else EXIT_FAIL


def parse_sets(items: list[str]) -> list[Any]:
    from .hunt import RuleSet

    sets = []
    for item in items:
        name, sep, path = item.partition("=")
        if not sep or not name or not path:
            raise ValueError(f"--rules takes name=folder, not {item!r}")
        if not Path(path).exists():
            raise FileNotFoundError(f"no such folder: {path}")
        sets.append(RuleSet(name, path))
    return sets


def cmd_hunt(a: argparse.Namespace) -> int:
    from . import analysis, hunt

    sets = parse_sets(a.rules)
    if not Path(a.data).is_dir():
        raise FileNotFoundError(f"no such folder: {a.data}")
    h = hunt.hunt(sets, a.data, a.metadata, a.reference, a.workers, a.limit)
    if not h["datasets"]:
        raise ValueError(f"no host archives (atomic/windows/*/host/*.zip) under {a.data}")
    sources = {"data": a.name or a.data, "rules": {s.name: s.path for s in sets}}
    rep = analysis.summarise(h, sources)
    for line in analysis.summary_lines(rep):
        print(line)
    if a.out:
        out = Path(a.out)
        write_json(out / "hunt.json", rep)
        write_text(out / "hunt.md", report.render_hunt(rep))
        report.hunt_figure(rep, out / "hunt.png")
        print(f"written: {out / 'hunt.json'}, {out / 'hunt.md'}, {out / 'hunt.png'}")
    return EXIT_OK


def cmd_scan(a: argparse.Namespace) -> int:
    from . import events as E
    from . import run as RUN
    from .sigma import load_dir

    rules, skipped = load_dir(a.rules)
    for path, why in skipped:
        print(f"skipped {path}: {why}", file=sys.stderr)
    prep = RUN.prepare(rules)
    evs: list[dict[str, Any]] = []
    for p in a.events:
        evs += list(E.read_path(p))
    res = RUN.run(prep, evs)
    by_id = {r.id: r for r in rules}
    alerts = sorted((i, rid) for rid, ix in res.hits.items() for i in ix)
    out = open(a.out, "w", encoding="utf-8", newline="\n") if a.out else sys.stdout  # noqa: SIM115
    try:
        for i, rid in alerts:
            r = by_id[rid]
            ev = {k: v for k, v in evs[i].items() if k}
            out.write(
                json.dumps(
                    {
                        "event": i,
                        "rule": r.title,
                        "id": rid,
                        "level": r.level,
                        "techniques": r.techniques,
                        "fields": ev,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
    finally:
        if a.out:
            out.close()
    print(
        f"{len(rules)} rules, {len(evs):,} events, {len(alerts):,} alerts from {len(res.hits)} rules", file=sys.stderr
    )
    return EXIT_OK


def cmd_fuzz(a: argparse.Namespace) -> int:
    from . import fuzz

    r = fuzz.fuzz(a.rules, a.events, a.seed)
    print(
        f"{r.rules:,} random rules, {r.compared:,} compared ({r.refused_own} refused here, {r.refused_reference} by pySigma); "
        f"{r.pairs:,} rule-event pairs, {r.matches:,} matches, {r.disagreements} disagreements"
    )
    for x in r.examples:
        print(json.dumps(x, ensure_ascii=False))
    return EXIT_FAIL if r.disagreements else EXIT_OK


def cmd_bench(a: argparse.Namespace) -> int:
    from . import bench

    sizes = []
    for item in a.sizes.split(","):
        r, _, e = item.partition("x")
        if not r.isdigit() or not e.isdigit() or int(r) < 1 or int(e) < 1:
            raise ValueError(f"--sizes takes RULESxEVENTS pairs, not {item!r}")
        sizes.append((int(r), int(e)))
    b = bench.run_bench(sizes, a.repeat, a.seed, a.fuzz_rules, a.fuzz_events)
    out = Path(a.out)
    write_json(out / "bench.json", b)
    write_text(out / "bench.md", report.render_bench(b))
    print(f"written: {out / 'bench.json'}, {out / 'bench.md'}")
    return EXIT_FAIL if b["fuzz"]["disagreements"] else EXIT_OK


def cmd_demo(a: argparse.Namespace) -> int:
    from . import demo

    r = demo.write(a.out)
    print(f"written: {a.out} ({r['datasets']} invented attacks, {r['events']} events, with ATT&CK metadata)")
    return EXIT_OK


def cmd_render(a: argparse.Namespace) -> int:
    doc = json.loads(Path(a.json).read_text(encoding="utf-8"))
    kinds = {
        "hunt": report.render_hunt,
        "regression": report.render_regression,
        "pack": report.render_pack,
        "bench": report.render_bench,
    }
    kind = doc.get("kind") if isinstance(doc, dict) else None
    if kind not in kinds:
        raise ValueError(f"{a.json} is not a result of dac")
    text = kinds[kind](doc)
    if a.output:
        write_text(Path(a.output), text)
    else:
        sys.stdout.write(text)
    return EXIT_OK


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dac",
        description="Detection as code: Sigma rules linted, tested, and measured against recorded attacks, evaluated twice.",
    )
    p.add_argument("--version", action="version", version=f"dac {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("check", help="lint a rule pack and run its tests through both evaluators")
    s.add_argument(
        "rules", nargs="?", default="rules", help="folder of rules and their .test.yml files (default: rules)"
    )
    s.add_argument("--out", help="folder for pack.json and pack.md")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("regression", help="check SigmaHQ's rules against SigmaHQ's regression events")
    s.add_argument("sigma", help="a SigmaHQ checkout")
    s.add_argument("--product", default="windows", help="rules/<product> and regression_data to use (default: windows)")
    s.add_argument("--out", help="folder for regression.json and regression.md")
    s.set_defaults(fn=cmd_regression)

    s = sub.add_parser("hunt", help="run rule sets over Security-Datasets and measure what they detect")
    s.add_argument("--rules", action="append", required=True, help="name=folder, once per rule set")
    s.add_argument("--data", required=True, help="Security-Datasets atomic/windows folder")
    s.add_argument("--metadata", help="Security-Datasets atomic/_metadata folder")
    s.add_argument("--reference", action="store_true", help="also run every rule with pySigma's SQLite backend")
    s.add_argument("--workers", type=int, default=1, help="processes (default: 1)")
    s.add_argument("--limit", type=int, help="only the first N archives")
    s.add_argument("--name", help="name of the data in the report")
    s.add_argument("--out", help="folder for hunt.json, hunt.md and hunt.png")
    s.set_defaults(fn=cmd_hunt)

    s = sub.add_parser("scan", help="run rules over event files and print alerts as JSON lines")
    s.add_argument("--rules", required=True, help="folder of rules")
    s.add_argument("events", nargs="+", help="event files: JSON, JSON lines, zip or tar.gz")
    s.add_argument("--out", help="file for the alerts (default: print)")
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("fuzz", help="random rules and events: this evaluator against pySigma")
    s.add_argument(
        "--rules",
        type=int,
        default=int(os.environ.get("DAC_FUZZ_RULES", "1000")),
        help="random rules (default: 1000, or DAC_FUZZ_RULES)",
    )
    s.add_argument("--events", type=int, default=300, help="random events (default: 300)")
    s.add_argument("--seed", type=int, default=1)
    s.set_defaults(fn=cmd_fuzz)

    s = sub.add_parser("bench", help="time both evaluators and run the differential test")
    s.add_argument("--sizes", default="100x1000,500x2000", help="rules x events, comma separated")
    s.add_argument("--repeat", type=int, default=3, help="runs per size; the median is reported")
    s.add_argument("--seed", type=int, default=1)
    s.add_argument("--fuzz-rules", type=int, default=3000)
    s.add_argument("--fuzz-events", type=int, default=300)
    s.add_argument("--out", default="bench-out", help="folder for bench.json and bench.md")
    s.set_defaults(fn=cmd_bench)

    s = sub.add_parser("demo", help="write a small invented tree shaped like Security-Datasets")
    s.add_argument("out", help="folder to create")
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("render", help="Markdown from a JSON result")
    s.add_argument("json", help="pack.json, regression.json, hunt.json or bench.json")
    s.add_argument("-o", "--output", help="Markdown file (default: print)")
    s.set_defaults(fn=cmd_render)
    return p


def main(argv: list[str] | None = None) -> int:
    a = parser().parse_args(argv)
    try:
        code: int = a.fn(a)
        return code
    except (ValueError, FileNotFoundError, OSError) as e:
        print(f"dac: {e}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
