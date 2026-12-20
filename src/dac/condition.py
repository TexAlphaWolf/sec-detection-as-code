"""The condition of a Sigma rule ("selection and not filter", "1 of selection_*", "all of them") parsed into a small tree.

Grammar (lowest precedence first):  or_expr  := and_expr ("or" and_expr)*
                                    and_expr := not_expr ("and" not_expr)*
                                    not_expr := "not" not_expr | atom
                                    atom     := "(" or_expr ")" | ("1" | "all") "of" (pattern | "them") | name
Aggregations after a pipe ("| count() > 5") are not part of Sigma's current specification and are refused.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass


class ConditionError(ValueError):
    """The condition cannot be parsed, or names a search identifier that does not exist."""


@dataclass(frozen=True)
class Name:
    name: str


@dataclass(frozen=True)
class Not:
    item: Node


@dataclass(frozen=True)
class And:
    items: tuple[Node, ...]


@dataclass(frozen=True)
class Or:
    items: tuple[Node, ...]


Node = Name | Not | And | Or

TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


def tokens(text: str) -> list[str]:
    out = []
    pos = 0
    text = text.strip()
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m:  # pragma: no cover - the pattern matches any non-space run
            raise ConditionError(f"cannot read the condition at {text[pos:]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def _expand(quantifier: str, pattern: str, names: list[str]) -> Node:
    if pattern == "them":
        chosen = [n for n in names if not n.startswith("_")]
    else:
        chosen = [n for n in names if fnmatch.fnmatchcase(n, pattern)]
    if not chosen:
        raise ConditionError(f"'{quantifier} of {pattern}' matches no search identifier")
    items = tuple(Name(n) for n in chosen)
    if len(items) == 1:
        return items[0]
    return Or(items) if quantifier == "1" else And(items)


def parse(text: str, names: list[str]) -> Node:
    """The tree of `text`, with every name checked against `names` (the search identifiers, in rule order)."""
    if "|" in text:
        raise ConditionError("aggregations ('|') are not supported")
    toks = tokens(text)
    if not toks:
        raise ConditionError("the condition is empty")
    pos = 0

    def peek() -> str | None:
        return toks[pos].lower() if pos < len(toks) else None

    def take() -> str:
        nonlocal pos
        if pos >= len(toks):
            raise ConditionError("the condition ends too early")
        pos += 1
        return toks[pos - 1]

    def or_expr() -> Node:
        items = [and_expr()]
        while peek() == "or":
            take()
            items.append(and_expr())
        return items[0] if len(items) == 1 else Or(tuple(items))

    def and_expr() -> Node:
        items = [not_expr()]
        while peek() == "and":
            take()
            items.append(not_expr())
        return items[0] if len(items) == 1 else And(tuple(items))

    def not_expr() -> Node:
        if peek() == "not":
            take()
            return Not(not_expr())
        return atom()

    def atom() -> Node:
        tok = take()
        low = tok.lower()
        if tok == "(":
            node = or_expr()
            if peek() != ")":
                raise ConditionError("a parenthesis is not closed")
            take()
            return node
        if low in ("1", "all") and peek() == "of":
            take()
            return _expand(low, take(), names)
        if low in ("and", "or", "not", "of", ")"):
            raise ConditionError(f"unexpected '{tok}'")
        if tok not in names:
            raise ConditionError(f"unknown search identifier '{tok}'")
        return Name(tok)

    node = or_expr()
    if pos != len(toks):
        raise ConditionError(f"unexpected '{toks[pos]}'")
    return node


def names_in(node: Node) -> set[str]:
    if isinstance(node, Name):
        return {node.name}
    if isinstance(node, Not):
        return names_in(node.item)
    return set().union(*(names_in(i) for i in node.items))
