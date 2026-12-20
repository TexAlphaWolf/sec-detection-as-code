"""Running a set of rules over a set of events: each rule sees only the events of its log source; the matches of this
package's evaluator and, optionally, of the pySigma reference are kept side by side."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from . import events as E
from . import reference as R
from .sigma import Rule


@dataclass
class Prepared:
    """Rules grouped by log source, with what could not be placed."""

    by_source: dict[E.Source, list[Rule]]
    unmapped: dict[str, str]  # rule id -> reason
    sql: dict[str, list[str]] = field(default_factory=dict)  # rule id -> queries (reference)
    refused: dict[str, str] = field(default_factory=dict)  # rule id -> why pySigma refused it


def prepare(rules: list[Rule], reference: bool = False) -> Prepared:
    by: dict[E.Source, list[Rule]] = defaultdict(list)
    unmapped: dict[str, str] = {}
    for r in rules:
        try:
            by[E.source_of(r.logsource)].append(r)
        except E.UnknownSource as e:
            unmapped[r.id] = str(e)
    p = Prepared(dict(by), unmapped)
    if reference:
        for group in p.by_source.values():
            for r in group:
                try:
                    p.sql[r.id] = R.to_sql(r)
                except R.Refused as e:
                    p.refused[r.id] = str(e)
    return p


@dataclass
class Result:
    events: int
    in_scope: int  # events that at least one rule's log source covers
    hits: dict[str, list[int]]  # rule id -> indexes of the matched events (own evaluator)
    ref_hits: dict[str, list[int]]  # rule id -> indexes (reference), for the rules pySigma converted
    errors: dict[str, str]  # rule id -> an error while evaluating


def run(prep: Prepared, events: list[dict[str, Any]], reference: bool = False) -> Result:
    hits: dict[str, list[int]] = {}
    ref_hits: dict[str, list[int]] = {}
    errors: dict[str, str] = {}
    covered: set[int] = set()
    for source, rules in prep.by_source.items():
        idx = [i for i, e in enumerate(events) if E.in_source(e, source)]
        if not idx:
            continue
        covered.update(idx)
        subset = [events[i] for i in idx]
        for r in rules:
            try:
                found = [idx[j] for j, e in enumerate(subset) if r.matches(e)]
            except Exception as ex:  # a rule that fails on an event is reported, the run goes on
                errors[r.id] = f"{type(ex).__name__}: {ex}"
                continue
            if found:
                hits[r.id] = found
        if reference:
            todo = [r for r in rules if r.id in prep.sql]
            if todo:
                extra: set[str] = set()
                for r in todo:
                    extra |= R.fields_of(r)
                table = R.Table([{k: v for k, v in e.items() if k} for e in subset], extra)
                for r in todo:
                    try:
                        rows = sorted(table.match(prep.sql[r.id]))
                    except R.Refused as ex:
                        errors["ref:" + r.id] = str(ex)
                        continue
                    if rows:
                        ref_hits[r.id] = [idx[j] for j in rows]
    return Result(len(events), len(covered), hits, ref_hits, errors)
