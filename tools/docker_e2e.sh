#!/usr/bin/env bash
# End to end inside the image (read-only root, no capabilities, no network): the rule pack is linted and tested, the
# differential test runs, an invented Security-Datasets tree is written and hunted with both evaluators, a report is
# rebuilt exactly from its JSON, and the benchmark runs small. Needs Docker. Usage: tools/docker_e2e.sh [image]
set -euo pipefail
IMAGE="${1:-dac}"
VOL="dac-e2e-$$"
TMP="$(mktemp -d)"
trap 'docker volume rm -f "$VOL" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

[ "$(docker run --rm --entrypoint id "$IMAGE" -u)" != 0 ]   # not root
docker volume create "$VOL" >/dev/null
docker run --rm --user 0 -v "$VOL":/data --entrypoint chown "$IMAGE" 10001 /data

SECURE=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --network none)
RUN=(docker run --rm "${SECURE[@]}" -v "$VOL":/data "$IMAGE")
cat_file() { docker run --rm --entrypoint cat -v "$VOL":/data "$IMAGE" "$1" > "$2"; }

"${RUN[@]}" check /app/rules | grep -q '^25 rules, 64 test events, 0 failed, 0 findings, 23 ATT&CK techniques'
"${RUN[@]}" fuzz --rules 300 --events 150 | grep -q ' 0 disagreements$'
"${RUN[@]}" demo /data/demo | grep -q '5 invented attacks, 37 events'
out="$("${RUN[@]}" hunt --rules pack=/app/rules --data /data/demo/atomic/windows --metadata /data/demo/atomic/_metadata --reference --workers 2 --name demo --out /data/r 2>/dev/null)"
grep -q 'pack: 25 rules (25 with a Windows log source here); 7 fired, 7 alerts in 4 datasets; detected 4 of 5 recorded attacks' <<<"$out"
grep -q 'same matches on 7 of 7 rule-dataset pairs' <<<"$out"
cat_file /data/r/hunt.md "$TMP/hunt.md"
"${RUN[@]}" render /data/r/hunt.json -o /data/r/again.md >/dev/null
cat_file /data/r/again.md "$TMP/again.md"
cmp "$TMP/hunt.md" "$TMP/again.md"                              # the report is rebuilt exactly from the JSON
cat_file /data/r/hunt.png "$TMP/hunt.png"
[ "$(head -c 4 "$TMP/hunt.png" | tail -c 3)" = "PNG" ]

# the data mounted read-only, the way the real datasets are read
docker run --rm "${SECURE[@]}" -v "$VOL":/in:ro "$IMAGE" hunt --rules pack=/app/rules --data /in/demo/atomic/windows 2>/dev/null | grep -q '7 alerts in 4 datasets'

"${RUN[@]}" bench --sizes 20x100 --repeat 1 --fuzz-rules 100 --fuzz-events 50 --out /data/bench >/dev/null
set +e; "${RUN[@]}" hunt --rules pack=/nope --data /data/demo >/dev/null 2>&1; rc=$?; set -e   # a missing folder is exit code 2
[ "$rc" = 2 ]
echo "docker end-to-end: OK"
