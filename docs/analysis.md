# Analysis

All numbers come from [`results/hunt.json`](results/hunt.json), [`results/pack.json`](results/pack.json),
[`results/regression.json`](results/regression.json) and [`results/bench.json`](results/bench.json), produced by
`tools/run_real.ps1` and `tools/run_full.ps1` on a PC with 12 CPUs (Docker Desktop, Python 3.14.11 in the image).

## The data

121 Windows recordings of attacks from Security-Datasets, 817,024 events. 110 recordings name their ATT&CK techniques
(54 different ones); they are grouped by the dataset's own tactic folders, which follow the ATT&CK of 2020: 40 under
defense evasion, 26 lateral movement, 21 credential access, 9 discovery, 7 persistence, 4 execution, 2 privilege
escalation, 1 collection.

## Detection

| Tactic folder | Recordings | Pack | SigmaHQ |
|---|---|---|---|
| credential access | 21 | 10 | 15 |
| defense evasion | 40 | 4 | 23 |
| lateral movement | 26 | 3 | 15 |
| persistence | 7 | 5 | 7 |
| discovery | 9 | 0 | 3 |
| execution | 4 | 0 | 1 |
| privilege escalation | 2 | 0 | 2 |
| collection | 1 | 0 | 1 |
| **all** | **110** | **22 (20.0%)** | **67 (60.9%)** |

Together the two sets detect 68 recordings: SigmaHQ finds everything the pack finds except one (Empire Invoke
DLLInjection, caught by the pack's "Thread started in another process by a script host or proxy binary").

The pack was written before the hunt and has not been tuned to it. With 25 rules it reaches a third of what SigmaHQ's
2,353 applicable rules reach, and most of it where the rules aim: credential dumping (LSASS access, comsvcs MiniDump,
ntdsutil, reg save, DCSync) and persistence (Run keys, scheduled tasks, WMI subscriptions).

### What nobody detects

SigmaHQ misses 13 of the 54 techniques in every recording that shows them: T1069.002 (2 recordings), T1056.002,
T1218.004, T1055.001, T1222.001, T1055.002, T1012, T1049, T1087.002, T1059.005 and three more with one recording each.
Most are discovery and process injection.

The pack misses 38 techniques, led by T1562.002 (17 recordings that switch event logging off), T1021.002 (7, SMB and
admin shares) and T1021.003 (4, DCOM). The pack has no rule for T1562.002 (today T1685.001) or DCOM; its T1021.002
rule looks for the named pipes of PsExec-style tools and fires in none of the 7 recordings. These are the obvious
next rules.

## ATT&CK changed under the data

The first run of this hunt counted 58 detections for SigmaHQ. All 17 recordings labelled T1562.002 (Disable Windows
Event Logging) had alerts, 2 to 103 each, and none counted as detected. The reason: ATT&CK 19 (April 2026) revoked
T1562 and its sub-techniques and moved them to T1685 under the new Defense Impairment tactic. SigmaHQ r2026-07-01
already tags its rules T1685.001; the recordings, from 2020, say T1562.002.

dac now compares techniques in today's IDs, following MITRE's revocations (T1562.002 → T1685.001, T1562.004 → T1686).
With that, SigmaHQ detects 8 of the 17 recordings (rules such as "Audit Policy Tampering Via Auditpol" and
"Security Event Logging Disabled via MiniNt Registry Key") and 67 attacks in all. The pack's count did not change.

The same check, applied to the pack, found four of its own rules still using retired tags (`attack.defense-evasion`,
T1562.001, T1070.001); the linter now rejects them and the rules use `attack.stealth`, `attack.defense-impairment`,
T1685 and T1685.005. Anyone measuring coverage with an ATT&CK version older than the rules' (or newer) gets a number
that is wrong without any error.

## Noise

| Rule set | Rules fired | Alerts | Datasets with an alert | Most frequent rule |
|---|---|---|---|---|
| Pack | 18 | 238 | 63 | Security event log cleared: 27 datasets |
| SigmaHQ | 258 | 6,305 | 115 | User Logoff Event (informational): 87 datasets, 931 alerts |

SigmaHQ's ten rules that fire in the most datasets are mostly informational or low ("User Logoff Event",
"Suspicious High IntegrityLevel Conhost Legacy Option", "New PowerShell Instance Created", "Local Accounts
Discovery"), the kind a SOC routes to a dashboard, not to an analyst. One rule, "Alternate PowerShell Hosts -
PowerShell Module", produces 2,575 alerts in 18 datasets: 41% of all SigmaHQ alerts from one rule.

The pack's noisiest rule, "Security event log cleared", fires in 27 recordings and none of them is labelled as log
clearing: the recordings were made on lab machines whose log was cleared to start a clean capture, often as their
first event. In production the same alert is worth a look every time; in this data it is a property of how the data
was made. The pack fires 2 critical, 8 high, 7 medium and 1 low rule; SigmaHQ 11 critical, 122 high, 89 medium, 30
low and 6 informational.

## The two evaluators

| Comparison | Result |
|---|---|
| Pack test events (64) | every test passes in both |
| SigmaHQ regression samples | 176 of 176 as expected in dac and in pySigma, same count in all 176 |
| Hunt, pack | 93 of 93 rule-dataset pairs identical (238 matches each) |
| Hunt, SigmaHQ | 901 of 901 rule-dataset pairs identical (6,305 matches each) |
| Random rules (seed 1) | 3,000 rules, 900,000 rule-event pairs, 265,971 matches, 0 disagreements |

Getting there found real differences, now fixed in dac or in the test harness, and documented in
[limitations](limitations.md): the SQLite backend expects every value as text in case-insensitive columns (a numeric
`LogonType` or a boolean field compared differently before), and its `windash` expands every dash of a value when
there are at most three, where pySigma's core only expands dashes at the start of a word.

## Speed

| Rules × events | dac | pySigma SQLite |
|---|---|---|
| 100 × 1,000 | 324.4 ms (308,261 checks/s) | 40.4 ms (2,476,203 checks/s) |
| 500 × 2,000 | 3.33 s (300,648 checks/s) | 431.8 ms (2,315,894 checks/s) |

SQLite is about 8 times faster: its matching runs in C, dac's in Python. For the real hunt this is not the limit:
817,024 events, 2,378 applicable rules and both evaluators take 3.6 minutes with 12 processes (3,811 events a second, reading and
decompressing included), because each rule only sees the events of its log source.
