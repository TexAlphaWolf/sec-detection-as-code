"""Markdown and figures from the JSON results (hunt, regression, pack, bench): pure functions of the JSON."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def pct(n: int, d: int) -> str:
    return f"{100 * n / d:.1f}%" if d else "n/a"


def duration(s: float) -> str:
    if s < 1:
        return f"{s * 1000:.1f} ms"
    if s < 120:
        return f"{s:.2f} s"
    return f"{s / 60:.1f} min"


def clean(text: object) -> str:
    """Text from rules or data, safe in a Markdown table cell."""
    return "".join(f"\\x{ord(c):02x}" if ord(c) < 0x20 or ord(c) == 0x7F else c for c in str(text)).replace("|", "\\|")


def table(head: list[str], rows: list[list[Any]]) -> list[str]:
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(clean(c) for c in row) + " |" for row in rows]
    return out


def render_hunt(rep: dict[str, Any]) -> str:
    d = rep["datasets"]
    src = rep["sources"]
    lines = [
        "# Rules against recorded attacks",
        "",
        f"dac {rep['version']}. Data: {clean(src.get('data', ''))}. Rule sets: "
        + ", ".join(f"{clean(k)} ({clean(v)})" for k, v in src.get("rules", {}).items())
        + ".",
        "",
        f"{d['archives']} archives of host events, {d['with_events']} with events, {d['events']:,} events in all; "
        f"{d['with_metadata']} have ATT&CK metadata ({d['techniques']} techniques"
        + (
            f"; {len(d['relabelled'])} of them revoked since and compared as their ATT&CK {rep['attack']} replacement: "
            + ", ".join(f"{t} as {n}" for t, n in d["relabelled"].items())
            if d.get("relabelled")
            else ""
        )
        + "). "
        f"Read and evaluated in {duration(rep['elapsed_s'])} with {rep['workers']} process{'' if rep['workers'] == 1 else 'es'}"
        + (f" ({rep['speed_events_per_s']:,.0f} events a second)" if rep.get("speed_events_per_s") else "")
        + (", every rule also run by pySigma's SQLite backend." if rep["reference"] else "."),
    ]
    for name, s in rep["sets"].items():
        r, a = s["rules"], s["agreement"]
        lines += [
            "",
            f"## Rule set: {clean(name)}",
            "",
            *table(
                ["What", "Value"],
                [
                    ["Rules loaded", f"{r['loaded']:,} (of {r['total']:,} files)"],
                    ["With a Windows log source mapped here", f"{r['mapped']:,}"],
                    ["With an ATT&CK technique", f"{r['with_technique']:,}"],
                    ["Events in the scope of at least one rule", f"{s['events_in_scope']:,}"],
                    ["Rules that fired at least once", f"{s['rules_fired']:,}"],
                    ["Alerts (matched events)", f"{s['alerts']:,}"],
                    ["Datasets with at least one alert", f"{s['datasets_with_alerts']}"],
                    [
                        "Recorded attacks detected by a rule of their technique",
                        f"{s['detected']} of {s['with_metadata']} ({pct(s['detected'], s['with_metadata'])})",
                    ],
                ],
            ),
            "",
            "Unmapped log sources: "
            + (", ".join(f"{clean(k)} {v}" for k, v in sorted(s["rules"]["unmapped"].items())) or "none")
            + ".",
            "",
            "Rules that fired, by level: " + ", ".join(f"{k} {v:,}" for k, v in s["fired_levels"].items()) + ".",
            "",
            "### Detection by tactic folder",
            "",
            *table(
                ["Folder", "Detected", "Datasets"],
                [[k, v["detected"], v["datasets"]] for k, v in s["by_tactic"].items()],
            ),
            "",
            "### Rules that fire in the most datasets",
            "",
            *table(
                ["Rule", "Level", "Datasets", "Alerts"],
                [[n["title"], n["level"], n["datasets"], f"{n['alerts']:,}"] for n in s["noisy"]],
            ),
        ]
        if rep["reference"]:
            lines += [
                "",
                f"pySigma converted {r['reference']:,} of {r['loaded']:,} rules (refused {r['refused']}). On the "
                f"{a['pairs']:,} rule-dataset pairs where either evaluator found something, both found the same events on "
                f"{a['identical']:,} ({a['own_matches']:,} matches here, {a['reference_matches']:,} for pySigma)"
                + (
                    ". Rules that differ: "
                    + ", ".join(f"{clean(x['title'])} ({x['datasets']})" for x in a["differing_rules"])
                    if a["differing_rules"]
                    else ""
                )
                + ".",
            ]
        lines += [
            "",
            "### Datasets",
            "",
            *table(
                ["Dataset", "Techniques", "Events", "Rules fired", "Alerts", "Detected by"],
                [
                    [
                        x["title"],
                        " ".join(x["techniques"]),
                        f"{x['events']:,}",
                        x["rules_fired"],
                        f"{x['alerts']:,}",
                        "; ".join(x["by"]) if x["detected"] else "-",
                    ]
                    for x in s["per_dataset"]
                ],
            ),
        ]
    return "\n".join(lines) + "\n"


def hunt_figure(rep: dict[str, Any], path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    names = list(rep["sets"])
    fig, ax = plt.subplots(1, 2, figsize=(13.5, 5.6))
    tactics = sorted({t for s in rep["sets"].values() for t in s["by_tactic"]})
    width = 0.8 / max(len(names), 1)
    colours = ["#0072B2", "#D55E00", "#009E73"]
    for k, name in enumerate(names):
        bt = rep["sets"][name]["by_tactic"]
        vals = [100 * bt[t]["detected"] / bt[t]["datasets"] if t in bt and bt[t]["datasets"] else 0 for t in tactics]
        ax[0].barh([i + k * width for i in range(len(tactics))], vals, height=width, label=name, color=colours[k % 3])
    ax[0].set_yticks(
        [i + width * (len(names) - 1) / 2 for i in range(len(tactics))], [t.replace("_", " ") for t in tactics]
    )
    ax[0].invert_yaxis()
    ax[0].set_xlabel("% of recorded attacks detected by a rule of their technique")
    ax[0].legend(frameon=False)
    big = max(names, key=lambda n: rep["sets"][n]["rules"]["loaded"])
    noisy = rep["sets"][big]["noisy"]
    ax[1].barh([n["title"][:48] for n in noisy][::-1], [n["datasets"] for n in noisy][::-1], color="#CC79A7")
    ax[1].set_xlabel(f"datasets where the rule fired (of {rep['datasets']['with_events']})")
    ax[1].set_title(f"Rules that fire most often ({big})")
    for a in ax:
        a.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=100)
    plt.close(fig)


def render_regression(r: dict[str, Any]) -> str:
    lines = [
        "# SigmaHQ regression data",
        "",
        f"{r['rules']:,} {r['product']} rules loaded ({r['skipped']} skipped). {r['samples']} regression samples: "
        f"{r['no_json']} without a JSON copy of the event, {r['not_found']} for a rule not found, {r['checked']} checked "
        f"({r['with_count']} with an expected number of matches, the others expecting at least one).",
        "",
        *table(
            ["Check", "Samples"],
            [
                ["This evaluator finds what is expected", f"{r['own_ok']} of {r['checked']}"],
                ["pySigma's SQLite backend finds what is expected", f"{r['reference_ok']} of {r['checked']}"],
                ["Both give the same number of matches", f"{r['same']} of {r['checked']}"],
            ],
        ),
    ]
    if r["failures"]:
        lines += [
            "",
            "## Not as expected",
            "",
            *table(
                ["Rule", "Expected", "Here", "pySigma"],
                [[f.get("title"), f["expected"], f["own"], f["reference"]] for f in r["failures"]],
            ),
        ]
    return "\n".join(lines) + "\n"


def render_pack(p: dict[str, Any]) -> str:
    lines = [
        "# Rule pack",
        "",
        f"{p['rules']} rules, {p['cases']} test events (each checked by this evaluator and by pySigma), "
        f"{p['failures']} failed cases, {len(p['findings'])} lint findings; {len(p['techniques'])} ATT&CK techniques.",
        "",
        *table(
            ["Rule", "Techniques", "Level", "Tests"],
            [[x["title"], " ".join(x["techniques"]), x["level"], x["cases"]] for x in p["results"]],
        ),
    ]
    if p["findings"]:
        lines += [
            "",
            "## Findings",
            "",
            *table(["File", "Finding"], [[f["path"], f["message"]] for f in p["findings"]]),
        ]
    return "\n".join(lines) + "\n"


def render_bench(b: dict[str, Any]) -> str:
    env = b["environment"]
    lines = [
        "# Benchmark",
        "",
        f"dac {env['dac']}, Python {env['python']}, {env['system']}, {env['cpus']} CPUs; median of {env['repeat']} runs.",
        "",
        "## Evaluation",
        "",
        *table(
            ["Rules", "Events", "Evaluator", "Time", "Rule-event checks a second"],
            [
                [
                    f"{x['rules']:,}",
                    f"{x['events']:,}",
                    x["what"],
                    duration(x["seconds"]),
                    f"{x['rules'] * x['events'] / x['seconds']:,.0f}",
                ]
                for x in b["steps"]
            ],
        ),
        "",
        "## Differential test",
        "",
        f"{b['fuzz']['rules']:,} random rules over {b['fuzz']['events']:,} random events (seed {b['fuzz']['seed']}): "
        f"{b['fuzz']['compared']:,} rules compared, {b['fuzz']['pairs']:,} rule-event pairs, {b['fuzz']['matches']:,} matches, "
        f"{b['fuzz']['disagreements']} disagreements.",
    ]
    return "\n".join(lines) + "\n"
