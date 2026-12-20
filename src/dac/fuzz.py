"""Differential testing: random Sigma rules and random events, each rule evaluated by this package and by pySigma's
SQLite backend; nothing is known in advance except that the two must agree on every event."""

from __future__ import annotations

import random
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from . import reference as R
from .sigma import Rule, rule_from_dict

WORDS = [
    "cmd",
    "powershell",
    "lsass",
    "Temp",
    "AppData",
    "System32",
    "rundll32",
    "-enc",
    "/c",
    "whoami",
    "a*b",
    "x?y",
    "C:\\",
    "\\\\",
    "%",
]
IMAGES = [
    "C:\\Windows\\System32\\cmd.exe",
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "C:\\Users\\bob\\AppData\\Local\\Temp\\a b.exe",
    "C:\\Windows\\System32\\rundll32.exe",
]
IPS = ["10.0.0.5", "192.168.1.20", "172.18.39.6", "8.8.8.8", "fe80::1", "not-an-ip"]
FIELDS = ["Image", "CommandLine", "ParentImage", "User", "GrantedAccess", "DestinationIp", "DestinationPort", "Missing"]


def random_text(rng: random.Random) -> str:
    parts = [rng.choice(WORDS + IMAGES) for _ in range(rng.randint(1, 3))]
    text = rng.choice([" ", "", "\\", " /"]).join(parts)
    return text.upper() if rng.random() < 0.2 else text


def random_event(rng: random.Random) -> dict[str, Any]:
    e: dict[str, Any] = {}
    if rng.random() < 0.9:
        e["Image"] = rng.choice(IMAGES) if rng.random() < 0.7 else rng.choice(IMAGES).lower()
    if rng.random() < 0.9:
        e["CommandLine"] = random_text(rng)
    if rng.random() < 0.6:
        e["ParentImage"] = rng.choice(IMAGES)
    if rng.random() < 0.5:
        e["User"] = rng.choice(["NT AUTHORITY\\SYSTEM", "THESHIRE\\pgustavo", "", "bob"])
    if rng.random() < 0.5:
        e["GrantedAccess"] = rng.choice(["0x1010", "0x1FFFFF", "0x1410", "0x40"])
    if rng.random() < 0.5:
        e["DestinationIp"] = rng.choice(IPS)
    if rng.random() < 0.5:
        e["DestinationPort"] = rng.choice([88, 443, "445", 3389, "x"])
    return e


def pattern_from(text: str, rng: random.Random) -> str:
    """A value cut from `text`, sometimes with wildcards, sometimes with escaped wildcards."""
    if not text:
        return "*"
    a = rng.randint(0, max(0, len(text) - 1))
    b = rng.randint(a + 1, len(text))
    v = text[a:b]
    roll = rng.random()
    if roll < 0.2:
        v = "*" + v
    elif roll < 0.35:
        v = v[: len(v) // 2] + "*" + v[len(v) // 2 :]
    elif roll < 0.45 and len(v) > 2:
        v = v[0] + "?" + v[2:]
    return v.replace("\\", "\\\\") if rng.random() < 0.1 else v


def random_item(rng: random.Random, sample: dict[str, Any]) -> tuple[str, Any]:
    f = rng.choice(FIELDS)
    base = str(sample.get(f, random_text(rng)))
    kind = rng.random()
    if f == "DestinationIp" and kind < 0.3:
        return f + "|cidr", rng.choice(["10.0.0.0/8", "192.168.0.0/16", "8.8.8.8/32", "fe80::/10"])
    if f == "DestinationPort" and kind < 0.3:
        return f + "|" + rng.choice(["gt", "gte", "lt", "lte"]), rng.choice([88, 443, 1000])
    if kind < 0.05:
        return f + "|exists", rng.choice([True, False])
    if kind < 0.1:
        return f, None
    if kind < 0.17:
        return f + "|re" + rng.choice(["", "|i"]), rng.choice(["cmd", "^C:\\\\Windows", "exe$", "[0-9]{2}", "(?i)temp"])
    if kind < 0.22:
        return f + "|fieldref" + rng.choice(["", "|contains", "|endswith"]), rng.choice(
            ["Image", "ParentImage", "CommandLine"]
        )
    mods = rng.choice(
        [
            "",
            "|contains",
            "|startswith",
            "|endswith",
            "|contains|all",
            "|contains|windash",
            "|endswith|cased",
            "|contains|cased",
        ]
    )
    if mods.endswith("|all") or rng.random() < 0.3:
        return f + mods, [pattern_from(base, rng) for _ in range(rng.randint(2, 3))]
    return f + mods, pattern_from(base, rng)


def random_rule(rng: random.Random, samples: list[dict[str, Any]], index: int) -> dict[str, Any]:
    names = [f"sel{i}" for i in range(rng.randint(1, 4))]
    det: dict[str, Any] = {}
    for n in names:
        sample = rng.choice(samples)
        if rng.random() < 0.12:
            # keywords, without wildcards: in the reference a wildcard could reach from one field into the next
            det[n] = [
                pattern_from(random_text(rng), rng).replace("*", "").replace("?", "") or "cmd"
                for _ in range(rng.randint(1, 2))
            ]
        elif rng.random() < 0.2:
            det[n] = [dict([random_item(rng, sample)]) for _ in range(2)]  # list of maps
        else:
            det[n] = dict(random_item(rng, sample) for _ in range(rng.randint(1, 3)))

    def expr(depth: int) -> str:
        r = rng.random()
        if depth > 2 or r < 0.35:
            return rng.choice(names)
        if r < 0.5:
            return "not " + expr(depth + 1)
        if r < 0.6:
            return rng.choice(["1 of sel*", "all of sel*", "1 of them"])
        if r < 0.7:
            return f"({expr(depth + 1)} {rng.choice(['and', 'or'])} {expr(depth + 1)})"
        return f"{expr(depth + 1)} {rng.choice(['and', 'or'])} {expr(depth + 1)}"

    det["condition"] = expr(0)
    return {
        "title": f"random rule {index}",
        "id": f"00000000-0000-4000-8000-{index:012d}",
        "status": "test",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": det,
        "level": "low",
    }


@dataclass
class FuzzResult:
    rules: int = 0
    compared: int = 0
    refused_reference: int = 0
    refused_own: int = 0
    pairs: int = 0
    matches: int = 0
    disagreements: int = 0
    reasons: Counter[str] = field(default_factory=Counter)
    examples: list[dict[str, Any]] = field(default_factory=list)


def fuzz(rules: int, events: int, seed: int) -> FuzzResult:
    rng = random.Random(seed)
    evs = [random_event(rng) for _ in range(events)]
    table = R.Table(evs, FIELDS)
    out = FuzzResult()
    for i in range(rules):
        doc = random_rule(rng, evs, i)
        out.rules += 1
        try:
            rule: Rule = rule_from_dict(doc).compile()
        except Exception as e:  # a random rule this evaluator refuses: counted
            out.refused_own += 1
            out.reasons["own: " + type(e).__name__] += 1
            continue
        try:
            rows = table.match(R.to_sql(rule))
        except R.Refused as e:
            out.refused_reference += 1
            out.reasons["pySigma: " + str(e).split(":")[0]] += 1
            continue
        out.compared += 1
        for j, ev in enumerate(evs):
            a = rule.matches(dict(ev))
            b = j in rows
            out.pairs += 1
            out.matches += a
            if a != b:
                out.disagreements += 1
                if len(out.examples) < 5:
                    out.examples.append({"rule": doc["detection"], "event": ev, "own": a, "reference": b})
    return out
