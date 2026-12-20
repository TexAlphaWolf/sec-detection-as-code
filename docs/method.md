# Method

## Questions

1. Do the rules of the pack do what their tests say, in more than one Sigma implementation?
2. Does dac's evaluator read Sigma the way the reference implementation does?
3. Against recorded attacks, what does each rule set detect, and how much does it fire on everything else?

## Data

- **Rules.** The pack in [`rules/`](../rules) (25 rules written for this project, dated 2026-12-18) and every Windows rule
  of SigmaHQ at release `r2026-07-01` (2,403 files under `rules/windows`). SigmaHQ is downloaded, never copied here.
- **Regression events.** SigmaHQ's `regression_data`: 187 samples, each a recorded event and the number of matches a
  rule must give. 11 samples have only an EVTX file and no JSON copy and are skipped; 176 are checked, 154 of them
  with an exact count and the rest with "at least one".
- **Recorded attacks.** Security-Datasets (OTRF) at commit `d9d40ef`: the Windows atomic datasets, 121 archives of host
  events (817,024 events from Sysmon, Security, System, PowerShell and other channels). 110 of them have a metadata
  file that names the ATT&CK techniques the recording shows (54 techniques in all). The archives of network
  traffic in the same tree are left out: the rules are for host logs.
- **ATT&CK.** Enterprise ATT&CK 20.1 (2026-11-05) from MITRE's STIX bundle, reduced by `tools/make_attack.py` to the
  tactics, the live techniques, the revoked techniques with their replacements, and the deprecated ones.

## How a rule meets an event

An event is a flat map of fields (EVTX-style JSON is flattened: `Event.System.EventID` becomes `EventID`,
`EventData` fields come up to the top). A rule applies only to events of its log source: a category such as
`process_creation` maps to the Sysmon channel and event IDs (event 1, and also Security 4688 with its field names
aliased to Sysmon's), a service such as `security` to its channel. Inside the log source, the detection is evaluated
by dac and, separately, by pySigma: the rule is converted to SQL by pySigma's SQLite backend and run on a table
holding the same events.

## How a detection is counted

A recorded attack counts as **detected by a rule set** when at least one rule of the set fires in it and that rule is
tagged with one of the attack's techniques, or with its parent or a sub-technique of it (T1003 and T1003.001 count,
T1003.001 and T1003.002 do not). Alerts from rules of other techniques are counted as alerts but not as detections:
in a lab recording they are often true (a logon, a PowerShell start) but they are not the attack the dataset is about.

Both sides are first brought to today's ATT&CK IDs. The recordings were labelled in 2020 and 2021; since then MITRE has
revoked some techniques and pointed each to its replacement. Two labels of this data are affected: T1562.002
(Disable Windows Event Logging) is compared as T1685.001, T1562.004 (Disable or Modify System Firewall) as T1686. A
rule tagged with a revoked ID is compared the same way.

## Agreement between the evaluators

For every rule and every dataset, both evaluators produce the set of matching event positions. A rule-dataset pair
is counted when either evaluator found something; the pair agrees when both sets are equal. The same comparison runs
on the pack's test events, on SigmaHQ's regression events, and on random rules over random events (`dac fuzz`): rules
built from the modifiers `contains`, `startswith`, `endswith`, `all`, `windash`, `cased`, `re`, `cidr`, `gt`/`lt`,
`exists` and `fieldref`, wildcards, lists, keywords and conditions with `1 of`, `all of`, `not` and
parentheses, over events whose values are drawn from the rules' own patterns so that matches are frequent.

## Timing

`dac bench` builds random rules and events of the given sizes and times, for each size, the median of three runs of
each evaluator: dac evaluating every compiled rule on every event; pySigma creating the SQLite table, loading the
events and running the converted queries. Compiling the rules (dac) and converting them to SQL (pySigma) happen once, outside
the timing. The hunt's duration
covers reading the archives, both evaluators and the summary.

## Reproducing

`tools/get_data.ps1` downloads the same versions; `tools/run_real.ps1` and `tools/run_full.ps1` run everything in
Docker with no network, a read-only file system and no capabilities. The results in [`docs/results`](results) come
from those scripts on a PC with 12 CPUs, Docker Desktop and Python 3.14.11 in the image.
