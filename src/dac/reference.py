"""The reference: each rule converted to SQL by pySigma's SQLite backend and run on the events in an SQLite table.

Only the detection logic is compared: both sides see the same events, already filtered by the same log source mapping
(`events.source_of`), so a difference between the two is a difference in how a rule's detection is read.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable
from typing import Any

from sigma.backends.sqlite.runtime import register_cidr, register_sqlite_functions
from sigma.backends.sqlite.sqlite import sqliteBackend
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule

from .sigma import Rule, text_of

FULLTEXT = "_fulltext"
# as the backend expects (and as Zircolite builds its table): text columns that compare without case, and one column with
# every value of the event for keyword searches
_BACKEND = sqliteBackend(fulltext_field=FULLTEXT)


class Refused(ValueError):
    """pySigma could not convert the rule (an unsupported feature, or a rule it judges invalid)."""


def to_sql(rule: Rule) -> list[str]:
    try:
        sr = SigmaRule.from_dict(rule.raw)
        queries = _BACKEND.convert_rule(sr)
    except SigmaError as e:
        raise Refused(f"{type(e).__name__}: {e}") from e
    except Exception as e:  # pySigma can fail in other ways on odd rules; that is a result too
        raise Refused(f"{type(e).__name__}: {e}") from e
    out = []
    for q in queries:
        if not isinstance(q, str) or not q.startswith("SELECT * FROM logs WHERE "):
            raise Refused(f"unexpected query shape: {str(q)[:60]}")
        out.append("SELECT rowid FROM logs WHERE " + q[len("SELECT * FROM logs WHERE ") :])
    return out


def _regexp(pattern: str | None, value: Any) -> int | None:
    if pattern is None or value is None:
        return None
    return 1 if re.search(pattern, str(value)) else 0


def _cell(v: Any) -> str | None:
    """Every value as text, the text the evaluator matches against (a number compares with a number in a rule through
    the column's text affinity)."""
    return text_of(v)


FIELD = re.compile(r"^([^|]+)")


def fields_of(rule: Rule) -> set[str]:
    """The field names a rule's detection uses (fieldref targets included)."""
    out: set[str] = set()

    def walk(x: Any) -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                name = str(k).split("|")[0]
                out.add(name)
                if "|fieldref" in str(k):
                    out.update(str(i) for i in (v if isinstance(v, list) else [v]))
        elif isinstance(x, list):
            for i in x:
                walk(i)

    for k, v in rule.detection.items():
        if k != "condition":
            walk(v)
    return out


class Table:
    """Events in an in-memory SQLite table named `logs`, one column per field name (case-insensitive, as SQLite)."""

    def __init__(self, events: list[dict[str, Any]], extra_fields: Iterable[str] = ()) -> None:
        self.db = sqlite3.connect(":memory:")
        register_sqlite_functions(self.db)
        register_cidr(self.db)
        self.db.create_function("regexp", 2, _regexp, deterministic=True)
        cols: dict[str, str] = {}
        for e in events:
            for k in e:
                if k and k.lower() not in cols:
                    cols[k.lower()] = k
        for f in extra_fields:
            if f and f.lower() not in cols:
                cols[f.lower()] = f
        self.columns = list(cols.values())
        self.columns = [c for c in self.columns if c.lower() != FULLTEXT] + [FULLTEXT]
        quoted = ", ".join('"' + c.replace('"', '""') + '" TEXT COLLATE NOCASE' for c in self.columns)
        self.db.execute(f"CREATE TABLE logs ({quoted})")
        index = {c.lower(): i for i, c in enumerate(self.columns)}
        rows = []
        for e in events:
            row: list[Any] = [None] * len(self.columns)
            row[-1] = "\n".join(t for k, v in e.items() if k and (t := text_of(v)) is not None)
            seen: set[str] = set()
            for k, v in e.items():
                if not k or k.lower() in seen:
                    continue
                seen.add(k.lower())
                row[index[k.lower()]] = _cell(v)
            rows.append(row)
        marks = ", ".join("?" * len(self.columns))
        self.db.executemany(f"INSERT INTO logs VALUES ({marks})", rows)

    def close(self) -> None:
        self.db.close()

    def __del__(self) -> None:
        self.db.close()

    def match(self, queries: list[str]) -> set[int]:
        """Indexes (0-based, in insertion order) of the events any of the queries selects."""
        hits: set[int] = set()
        for q in queries:
            try:
                hits.update(r[0] - 1 for r in self.db.execute(q))
            except sqlite3.Error as e:
                raise Refused(f"SQLite: {e}") from e
        return hits
