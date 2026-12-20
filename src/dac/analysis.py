"""The summary of a hunt (rule sets over Security-Datasets): what was read, what fired, which recorded attacks were
detected by a rule of the same ATT&CK technique, which rules fire everywhere, and how often the two evaluators agree.
A pure function of the hunt's result."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from . import __version__
from . import attack as A
from .datasets import related

TOP = 10


def summarise(h: dict[str, Any], sources: dict[str, Any]) -> dict[str, Any]:
    ds = h["datasets"]
    labels = {t for d in ds if d["dataset"] and d["events"] for t in d["dataset"]["techniques"]}
    out: dict[str, Any] = {
        "kind": "hunt",
        "version": __version__,
        "sources": sources,
        "elapsed_s": h["elapsed_s"],
        "workers": h["workers"],
        "reference": h["reference"],
        "datasets": {
            "archives": len(ds),
            "with_events": sum(d["events"] > 0 for d in ds),
            "events": sum(d["events"] for d in ds),
            "with_metadata": sum(d["dataset"] is not None and d["events"] > 0 for d in ds),
            "techniques": len(labels),
            "relabelled": {t: A.current(t) for t in sorted(labels) if A.current(t) != t},
        },
        "attack": A.version(),
        "sets": {},
    }
    out["speed_events_per_s"] = out["datasets"]["events"] / h["elapsed_s"] if h["elapsed_s"] else None
    for name, info in h["sets"].items():
        out["sets"][name] = _one_set(name, info, ds)
    return out


def _one_set(name: str, info: dict[str, Any], ds: list[dict[str, Any]]) -> dict[str, Any]:
    rules = info["rules"]
    fired_in: Counter[str] = Counter()
    alerts: Counter[str] = Counter()
    rows = []
    by_tactic: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    scoped = 0
    for d in ds:
        s = d["sets"][name]
        scoped += s["in_scope"]
        for rid, n in s["hits"].items():
            fired_in[rid] += 1
            alerts[rid] += n
        if d["events"] == 0 or d["dataset"] is None:
            continue
        techs = tuple(d["dataset"]["techniques"])
        good = sorted(rid for rid in s["hits"] if related(rules[rid]["techniques"], techs))
        detected = bool(good)
        by_tactic[d["category"]][0] += detected
        by_tactic[d["category"]][1] += 1
        rows.append(
            {
                "archive": d["archive"],
                "category": d["category"],
                "title": d["dataset"]["title"],
                "techniques": list(techs),
                "events": d["events"],
                "rules_fired": len(s["hits"]),
                "alerts": sum(s["hits"].values()),
                "detected": detected,
                "by": [rules[r]["title"] for r in good[:3]],
            }
        )
    with_meta = len(rows)
    compared = identical = own_m = ref_m = 0
    differing: Counter[str] = Counter()
    for d in ds:
        s = d["sets"][name]
        for rid in set(s["hits"]) | set(s["ref_hits"]):
            if not rules[rid]["reference"]:
                continue
            compared += 1
            own_m += s["hits"].get(rid, 0)
            ref_m += s["ref_hits"].get(rid, 0)
            if rid in s["differences"]:
                differing[rid] += 1
            else:
                identical += 1
    noisy = [
        {
            "title": rules[r]["title"],
            "level": rules[r]["level"],
            "datasets": n,
            "alerts": alerts[r],
            "techniques": rules[r]["techniques"],
        }
        for r, n in sorted(fired_in.items(), key=lambda kv: (-kv[1], -alerts[kv[0]], rules[kv[0]]["title"]))[:TOP]
    ]
    levels = Counter(rules[r]["level"] for r in fired_in)
    errors = sum(len(d["sets"][name]["errors"]) for d in ds)
    return {
        "rules": {
            "total": len(rules) + len(info["skipped"]),
            "loaded": len(rules),
            "skipped": len(info["skipped"]),
            "mapped": sum(r["mapped"] for r in rules.values()),
            "unmapped": dict(info["unmapped"]),
            "reference": sum(r["reference"] for r in rules.values()),
            "refused": len(info["refused"]),
            "with_technique": sum(bool(r["techniques"]) for r in rules.values()),
        },
        "events_in_scope": scoped,
        "alerts": sum(alerts.values()),
        "rules_fired": len(fired_in),
        "fired_levels": {k: levels.get(k, 0) for k in ("critical", "high", "medium", "low", "informational")},
        "datasets_with_alerts": sum(bool(d["sets"][name]["hits"]) for d in ds if d["events"]),
        "detected": sum(r["detected"] for r in rows),
        "with_metadata": with_meta,
        "by_tactic": {k: {"detected": v[0], "datasets": v[1]} for k, v in sorted(by_tactic.items())},
        "noisy": noisy,
        "agreement": {
            "pairs": compared,
            "identical": identical,
            "own_matches": own_m,
            "reference_matches": ref_m,
            "differing_rules": [{"title": rules[r]["title"], "datasets": n} for r, n in differing.most_common(TOP)],
        },
        "errors": errors,
        "per_dataset": rows,
    }


def summary_lines(rep: dict[str, Any]) -> list[str]:
    d = rep["datasets"]
    lines = [
        f"{d['archives']} archives, {d['with_events']} with events, {d['events']:,} events; {d['with_metadata']} with ATT&CK metadata"
    ]
    for name, s in rep["sets"].items():
        r, a = s["rules"], s["agreement"]
        lines.append(
            f"{name}: {r['loaded']:,} rules ({r['mapped']:,} with a Windows log source here); {s['rules_fired']:,} fired, "
            f"{s['alerts']:,} alerts in {s['datasets_with_alerts']} datasets; detected {s['detected']} of {s['with_metadata']} recorded attacks"
        )
        if rep["reference"]:
            lines.append(
                f"{name}: pySigma converted {r['reference']:,} rules; same matches on {a['identical']:,} of {a['pairs']:,} rule-dataset pairs "
                f"({a['own_matches']:,} against {a['reference_matches']:,} events)"
            )
    return lines
