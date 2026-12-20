"""Rule sets against recorded attacks: every rule over every dataset of Security-Datasets, with the ATT&CK techniques
each dataset shows, the matches of both evaluators, and the time it takes. Datasets are spread over processes."""

from __future__ import annotations

import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import datasets as D
from . import events as E
from . import run as RUN
from .sigma import Rule, load_dir

PROGRESS_EVERY = 20


@dataclass(frozen=True)
class RuleSet:
    name: str
    path: str


_STATE: dict[str, Any] = {}


def _init(sets: list[RuleSet], reference: bool) -> None:
    prepared = {}
    for s in sets:
        rules, skipped = load_dir(s.path)
        prepared[s.name] = (rules, skipped, RUN.prepare(rules, reference))
    _STATE["sets"] = prepared
    _STATE["reference"] = reference


def _one(path: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    p = Path(path)
    events = [e for e in E.read_bytes(p.name, p.read_bytes())]
    out: dict[str, Any] = {"archive": p.name, "category": p.parent.parent.name, "events": len(events), "sets": {}}
    for name, (_rules, _skipped, prep) in _STATE["sets"].items():
        res = RUN.run(prep, events, _STATE["reference"])
        diff = {}
        if _STATE["reference"]:
            for rid in prep.sql:
                a, b = set(res.hits.get(rid, [])), set(res.ref_hits.get(rid, []))
                if a != b:
                    diff[rid] = [len(a), len(b)]
        out["sets"][name] = {
            "in_scope": res.in_scope,
            "hits": {rid: len(ix) for rid, ix in res.hits.items()},
            "ref_hits": {rid: len(ix) for rid, ix in res.ref_hits.items()},
            "differences": diff,
            "errors": res.errors,
        }
    out["seconds"] = time.perf_counter() - t0
    return out


def rule_table(rules: list[Rule], prep: RUN.Prepared) -> dict[str, dict[str, Any]]:
    return {
        r.id: {
            "title": r.title,
            "path": r.path,
            "level": r.level,
            "techniques": r.techniques,
            "mapped": r.id not in prep.unmapped,
            "reference": r.id in prep.sql,
        }
        for r in rules
    }


def hunt(
    sets: list[RuleSet],
    data_root: str | Path,
    metadata: str | Path | None,
    reference: bool = False,
    workers: int = 1,
    limit: int | None = None,
) -> dict[str, Any]:
    archives = D.host_archives(data_root)
    if limit:
        archives = archives[:limit]
    meta = D.load_metadata(metadata) if metadata else {}
    t0 = time.perf_counter()
    _init(sets, reference)
    info = {}
    for name, (rules, skipped, prep) in _STATE["sets"].items():
        info[name] = {
            "rules": rule_table(rules, prep),
            "skipped": skipped,
            "unmapped": Counter(v.split(" '")[0] for v in prep.unmapped.values()),
            "refused": prep.refused,
        }
    results: list[dict[str, Any]] = []
    if workers <= 1:
        for i, a in enumerate(archives, 1):
            results.append(_one(str(a)))
            _note(i, len(archives), t0)
    else:
        with ProcessPoolExecutor(max_workers=workers, initializer=_init, initargs=(sets, reference)) as pool:
            futs = [pool.submit(_one, str(a)) for a in archives]
            for i, f in enumerate(as_completed(futs), 1):
                results.append(f.result())
                _note(i, len(archives), t0)
    results.sort(key=lambda r: (r["category"], r["archive"]))
    for r in results:
        d = meta.get(r["archive"])
        r["dataset"] = None if d is None else {"id": d.id, "title": d.title, "techniques": list(d.techniques)}
    return {
        "datasets": results,
        "sets": info,
        "elapsed_s": time.perf_counter() - t0,
        "workers": workers,
        "reference": reference,
    }


def _note(i: int, n: int, t0: float) -> None:
    if i % PROGRESS_EVERY == 0 or i == n:
        print(f"  {i} of {n} datasets, {time.perf_counter() - t0:.0f} s", file=sys.stderr, flush=True)
