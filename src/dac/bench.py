"""Timings: random rules over random events, by this evaluator and by pySigma's SQLite backend, and the differential
test that goes with them."""

from __future__ import annotations

import os
import platform
import random
import statistics
import time
from collections.abc import Callable
from functools import partial
from typing import Any

from . import __version__
from . import fuzz as F
from . import reference as R
from .sigma import Rule, rule_from_dict


def _time(fn: Callable[[], object], repeat: int) -> float:
    runs = []
    for _ in range(repeat):
        t0 = time.perf_counter()
        fn()
        runs.append(time.perf_counter() - t0)
    return statistics.median(runs)


def _own(rules: list[Rule], evs: list[dict[str, Any]]) -> None:
    for r in rules:
        for e in evs:
            r.matches(e)


def _ref(sql: list[list[str]], evs: list[dict[str, Any]]) -> None:
    t = R.Table(evs, F.FIELDS)
    for q in sql:
        t.match(q)


def run_bench(
    sizes: list[tuple[int, int]], repeat: int, seed: int, fuzz_rules: int, fuzz_events: int
) -> dict[str, Any]:
    steps = []
    for n_rules, n_events in sizes:
        rng = random.Random(seed)
        evs = [F.random_event(rng) for _ in range(n_events)]
        rules: list[Rule] = []
        sql: list[list[str]] = []
        for i in range(n_rules):
            r = rule_from_dict(F.random_rule(rng, evs, i)).compile()
            rules.append(r)
            sql.append(R.to_sql(r))

        own = partial(_own, rules, evs)
        ref = partial(_ref, sql, evs)
        steps.append({"rules": n_rules, "events": n_events, "what": "dac (Python)", "seconds": _time(own, repeat)})
        steps.append(
            {
                "rules": n_rules,
                "events": n_events,
                "what": "pySigma SQLite (table and queries)",
                "seconds": _time(ref, repeat),
            }
        )
    fz = F.fuzz(fuzz_rules, fuzz_events, seed)
    return {
        "kind": "bench",
        "environment": {
            "dac": __version__,
            "python": platform.python_version(),
            "system": f"{platform.system()} {platform.machine()}",
            "cpus": os.cpu_count(),
            "repeat": repeat,
            "seed": seed,
        },
        "steps": steps,
        "fuzz": {
            "rules": fz.rules,
            "events": fuzz_events,
            "seed": seed,
            "compared": fz.compared,
            "refused_own": fz.refused_own,
            "refused_reference": fz.refused_reference,
            "pairs": fz.pairs,
            "matches": fz.matches,
            "disagreements": fz.disagreements,
            "examples": fz.examples,
        },
    }
