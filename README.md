# sec-detection-as-code

[![CI](https://github.com/TexAlphaWolf/sec-detection-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/TexAlphaWolf/sec-detection-as-code/actions/workflows/ci.yml)
[![CodeQL](https://github.com/TexAlphaWolf/sec-detection-as-code/actions/workflows/codeql.yml/badge.svg)](https://github.com/TexAlphaWolf/sec-detection-as-code/actions/workflows/codeql.yml)
![Python](https://img.shields.io/badge/python-3.11%E2%80%933.14-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Detection rules treated like code: a pack of 25 Sigma rules for Windows, each with tests that must pass, a linter that
knows the current MITRE ATT&CK matrix, and a measurement of what the rules (and all 2,403 Windows rules of SigmaHQ)
actually detect in 817,024 events of recorded attacks.

`dac` evaluates Sigma itself, in Python, and every result is also computed by
[pySigma](https://github.com/SigmaHQ/pySigma)'s SQLite backend. The two evaluators are written independently and are
compared on everything: the pack's tests, SigmaHQ's regression events, every rule over every recorded attack, and
900,000 random rule-event pairs.

![Detection by tactic, and the rules that fire in the most datasets](docs/hunt.png)

## Results

Measured on a Windows PC (12 CPUs, Docker Desktop) against
[Security-Datasets](https://github.com/OTRF/Security-Datasets) (OTRF, commit d9d40ef: 121 Windows recordings of attacks,
110 with ATT&CK labels) and [SigmaHQ](https://github.com/SigmaHQ/sigma) release r2026-07-01.

| What | Pack (25 rules) | SigmaHQ (2,403 rules) |
|---|---|---|
| Rules that fired at least once | 18 | 258 |
| Alerts (matched events) | 238 | 6,305 |
| Recorded attacks detected by a rule of their technique | **22 of 110 (20.0%)** | **67 of 110 (60.9%)** |
| Rule-dataset pairs where dac and pySigma found the same events | 93 of 93 | 901 of 901 |

What the run printed (`tools/run_real.ps1`):

```text
25 rules, 64 test events, 0 failed, 0 findings, 23 ATT&CK techniques
2,403 rules, 176 regression samples checked: as expected 176 here, 176 with pySigma; same count 176
121 archives, 121 with events, 817,024 events; 110 with ATT&CK metadata
pack: 25 rules (25 with a Windows log source here); 18 fired, 238 alerts in 63 datasets; detected 22 of 110 recorded attacks
pack: pySigma converted 25 rules; same matches on 93 of 93 rule-dataset pairs (238 against 238 events)
sigmahq-r2026-07-01: 2,403 rules (2,353 with a Windows log source here); 258 fired, 6,305 alerts in 115 datasets; detected 67 of 110 recorded attacks
sigmahq-r2026-07-01: pySigma converted 2,353 rules; same matches on 901 of 901 rule-dataset pairs (6,305 against 6,305 events)
```

The whole hunt (both rule sets, both evaluators, 817,024 events) took 3.6 minutes with 12 processes. Speed of the
evaluators alone (`tools/run_full.ps1`, median of 3 runs):

| Rules | Events | Evaluator | Time | Rule-event checks a second |
|---|---|---|---|---|
| 100 | 1,000 | dac (Python) | 324.4 ms | 308,261 |
| 100 | 1,000 | pySigma SQLite (table and queries) | 40.4 ms | 2,476,203 |
| 500 | 2,000 | dac (Python) | 3.33 s | 300,648 |
| 500 | 2,000 | pySigma SQLite (table and queries) | 431.8 ms | 2,315,894 |

```text
3,000 random rules over 300 random events (seed 1): 3,000 rules compared, 900,000 rule-event pairs, 265,971 matches, 0 disagreements.
```

Full reports: [hunt](docs/results/hunt.md), [rule pack](docs/results/pack.md),
[SigmaHQ regression events](docs/results/regression.md), [benchmark](docs/results/bench.md); the JSON next to each is
the source of every number here (a test checks that this page matches it).

### What the numbers say

- **ATT&CK renumbering hides detections.** ATT&CK 19 (April 2026) split Defense Evasion into Stealth and Defense
  Impairment and moved Impair Defenses to T1685. The recordings are labelled T1562.002, SigmaHQ's rules T1685.001, so
  the same behaviour did not match: compared in today's IDs, SigmaHQ goes from 58 to 67 detected attacks. The pack's
  linter found the same problem in four of its own rules.
- **25 focused rules cover a third of what 2,353 rules cover.** The pack detects 22 recorded attacks, SigmaHQ 67; the
  pack is strongest on credential access (10 of 21) and persistence (5 of 7), and has nothing for the 17 recordings
  that switch off event logging.
- **Most noise comes from a few rules.** SigmaHQ's informational "User Logoff Event" alone fires in 87 of 121 datasets
  (931 alerts); "Security event log cleared" fires in 27 datasets, none labelled as log clearing, because the
  recordings often start by clearing the log.
- **The two evaluators agree everywhere they were compared**, and the SQLite backend is about 8 times faster than
  dac's pure-Python matching.

Details in [docs/analysis.md](docs/analysis.md).

## Quick start (Docker)

```powershell
git clone https://github.com/TexAlphaWolf/sec-detection-as-code.git
cd sec-detection-as-code
docker build -t dac .

# lint and test the rule pack (inside the image)
docker run --rm --network none --read-only --tmpfs /tmp dac check /app/rules

# a small invented dataset, then a hunt over it with both evaluators
docker run --rm --network none --read-only --tmpfs /tmp -v "${PWD}/demo:/data" dac demo /data/demo
docker run --rm --network none --read-only --tmpfs /tmp -v "${PWD}/demo:/data" dac hunt --rules pack=/app/rules `
    --data /data/demo/atomic/windows --metadata /data/demo/atomic/_metadata --reference --out /data/out
```

The real measurements, on Windows (PowerShell):

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
& .\tools\get_data.ps1     # SigmaHQ r2026-07-01 and Security-Datasets into .\data (git, about 130 MB)
& .\tools\run_real.ps1     # rule pack, SigmaHQ regression events, hunt: writes .\results
& .\tools\run_full.ps1     # benchmark and the 3,000-rule differential test
```

`tools/docker_e2e.ps1` (and `tools/docker_e2e.sh` on Linux) runs every command of the image and checks its output.

## Local install

```bash
python -m venv .venv
. .venv/bin/activate                 # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
dac check rules
pytest --cov
```

Python 3.11 to 3.14; the dependencies are pySigma, pySigma-backend-sqlite, PyYAML and matplotlib.

## Commands

| Command | What it does |
|---|---|
| `dac check [rules] [--out DIR]` | Lint every rule and run its `.test.yml` through both evaluators; exit 1 on any finding |
| `dac regression SIGMA [--out DIR]` | SigmaHQ's Windows rules against SigmaHQ's own regression events |
| `dac hunt --rules NAME=DIR ... --data DIR --metadata DIR [--reference] [--workers N]` | Rule sets over Security-Datasets: alerts, detection per ATT&CK technique, noisy rules, agreement |
| `dac scan --rules DIR FILES...` | Alerts as JSON lines for any event files (JSON, JSON lines, EVTX exported to JSON, zip, tar.gz) |
| `dac fuzz [--rules N] [--seed S]` | Random rules and events, dac against pySigma; exit 1 on a disagreement |
| `dac bench [--sizes 100x1000,...]` | Time both evaluators and run the differential test |
| `dac demo DIR` | Write a small invented tree shaped like Security-Datasets |
| `dac render RESULT.json` | Markdown from any JSON result |

## The rule pack

Each rule in [`rules/`](rules) sits next to a test file with events that must match and events that must not:

```yaml
# rules/credential_access/proc_creation_comsvcs_minidump.test.yml
match:
- Channel: Microsoft-Windows-Sysmon/Operational
  EventID: 1
  Image: C:\Windows\System32\rundll32.exe
  CommandLine: rundll32.exe C:\windows\System32\comsvcs.dll, MiniDump 624 C:\temp\l.dmp full
  ParentImage: C:\Windows\explorer.exe
nomatch:
- Channel: Microsoft-Windows-Sysmon/Operational
  EventID: 1
  Image: C:\Windows\System32\rundll32.exe
  CommandLine: rundll32.exe shell32.dll,Control_RunDLL
  ParentImage: C:\Windows\explorer.exe
```

`dac check` fails the build when a test fails in either evaluator, or when a rule breaks the house style: a lowercase
UUIDv4 id, a known status and level, a date, `falsepositives`, a file name in lowercase with underscores, a log source
the evaluator can map, unique ids and titles, and ATT&CK tags that exist in ATT&CK 20.1 (no revoked or deprecated
technique, every technique under one of the rule's tactics). The 25 rules cover 23 techniques across credential
access, persistence, execution, lateral movement, stealth, defense impairment, impact and command and control.

## Documentation

- [Method](docs/method.md): what is measured, and how a detection is counted
- [Architecture](docs/architecture.md): the evaluator, the reference, the hunt
- [Analysis](docs/analysis.md): the results in detail
- [Limitations](docs/limitations.md): what this does not do, and where the two evaluators could differ

## Data and licences

Nothing third-party is stored in this repository except the ATT&CK tables in `src/dac/attack.json`: the SigmaHQ rules
and the Security-Datasets recordings are downloaded by `tools/get_data.ps1` and stay in `data/`, which git ignores.

- SigmaHQ rules: [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License)
- Security-Datasets: MIT, Open Threat Research Forge
- MITRE ATT&CK: © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE
  Corporation. `src/dac/attack.json` is generated from
  [attack-stix-data](https://github.com/mitre-attack/attack-stix-data) by `tools/make_attack.py`.

The code and the rule pack are under the [MIT licence](LICENSE).
