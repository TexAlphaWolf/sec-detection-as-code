"""Write src/dac/attack.json from MITRE's ATT&CK STIX bundle (Enterprise).

The file keeps only what dac needs: the tactics, every technique with its name and tactics, the techniques that were
revoked and what replaced them, and the deprecated ones.

    git clone --depth 1 --filter=blob:none --sparse https://github.com/mitre-attack/attack-stix-data.git
    git -C attack-stix-data sparse-checkout set enterprise-attack
    python tools/make_attack.py attack-stix-data/enterprise-attack/enterprise-attack.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parent.parent / "src" / "dac" / "attack.json"


def external_id(obj: dict[str, Any]) -> str:
    return next(str(r["external_id"]) for r in obj["external_references"] if r.get("source_name") == "mitre-attack")


def build(bundle: dict[str, Any]) -> dict[str, Any]:
    objs = bundle["objects"]
    collection = next(o for o in objs if o["type"] == "x-mitre-collection")
    live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    tactics = sorted(o["x_mitre_shortname"] for o in live if o["type"] == "x-mitre-tactic")
    patterns = {o["id"]: o for o in objs if o["type"] == "attack-pattern"}
    techniques = {
        external_id(o): [o["name"], sorted({p["phase_name"] for p in o.get("kill_chain_phases", [])})]
        for o in live
        if o["type"] == "attack-pattern"
    }
    revoked = {
        external_id(patterns[o["source_ref"]]): external_id(patterns[o["target_ref"]])
        for o in objs
        if o["type"] == "relationship"
        and o["relationship_type"] == "revoked-by"
        and o["source_ref"] in patterns
        and o["target_ref"] in patterns
    }
    deprecated = sorted(
        external_id(o) for o in patterns.values() if o.get("x_mitre_deprecated") and not o.get("revoked")
    )
    return {
        "source": "MITRE ATT&CK Enterprise (https://attack.mitre.org), STIX bundle from mitre-attack/attack-stix-data",
        "notice": "(c) The MITRE Corporation. This work is reproduced and distributed with the permission of "
        "The MITRE Corporation.",
        "version": str(collection["x_mitre_version"]),
        "modified": str(collection["modified"])[:10],
        "tactics": tactics,
        "techniques": dict(sorted(techniques.items())),
        "revoked": dict(sorted(revoked.items())),
        "deprecated": deprecated,
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    data = build(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    with OUT.open("w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=0, ensure_ascii=False)
        f.write("\n")
    print(
        f"ATT&CK {data['version']} ({data['modified']}): {len(data['tactics'])} tactics, "
        f"{len(data['techniques'])} techniques, {len(data['revoked'])} revoked, {len(data['deprecated'])} deprecated"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
