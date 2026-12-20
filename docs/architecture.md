# Architecture

```text
rules/*.yml ──► sigma.py ──► Rule (compiled matchers) ──┐
                 condition.py (parser)                  │      run.py: events grouped by log source,
                                                        ├────► each rule on its own subset,
                 reference.py: pySigma → SQL ───────────┘      both evaluators side by side
                                                                         │
Security-Datasets ─► events.py (zip, tar.gz, JSON, EVTX JSON) ───────────┘
                     datasets.py (ATT&CK labels)                         │
                     attack.py (ATT&CK 20.1, revocations)                ▼
                                                hunt.py (process pool) ─► analysis.py ─► report.py
                                                                                       (Markdown, figure)
pack.py: lint + tests     regression.py: SigmaHQ regression_data     fuzz.py / bench.py: random rules
```

## The evaluator (`sigma.py`, `condition.py`)

A rule is loaded with `yaml.safe_load` and compiled once. Every search identifier becomes a function from an event to
a boolean; the condition is parsed by a small recursive-descent parser (`and`, `or`, `not`, parentheses,
`1 of x*`, `all of x*`, `1 of them`, `all of them`, with identifiers starting with `_` left out of `them`) into a
tree that calls those functions. Aggregations (`| count() > 5`) and Sigma correlation rules are refused with an error
rather than evaluated wrongly.

Values become compiled regular expressions: `*` and `?` are wildcards, `\*`, `\?` and `\\` are escapes, matching is
case-insensitive unless `cased` is given. `contains` searches, `startswith` anchors at the start, `endswith` at the end
(`\Z`), and a plain value must match the whole field. Supported modifiers: `contains`, `startswith`, `endswith`,
`all`, `re` (with `i`, `m`, `s`), `cidr`, `exists`, `cased`, `gt`, `gte`, `lt`, `lte`, `fieldref`, `base64`,
`base64offset`, `wide` / `utf16le`, `utf16be`, `utf16` and `windash`. Field names are matched without regard to case,
`null` matches a field that is missing or has no value, and keywords (a list without field names) search every field.

## The reference (`reference.py`)

The same rule is converted by pySigma 2.5 with the SQLite backend 2.3 to a `SELECT ... FROM logs WHERE ...` query.
The events go into an in-memory SQLite table with one `TEXT COLLATE NOCASE` column per field and a `_fulltext`
column for keyword searches, every value stored as text, which is the contract the backend's queries are written for.
The table registers the backend's own SQL functions (CIDR and the rest) and a `regexp` function. A rule pySigma
refuses is counted as refused, not as a disagreement.

## Events (`events.py`) and log sources

Archives are read in memory: zip, tar.gz or tar, and inside them JSON, JSON lines or JSON arrays. EVTX records
exported to JSON (`Event.System`, `Event.EventData`, `UserData`) are flattened to one level. `logsource` is mapped to
channels and event IDs: Sysmon categories (`process_creation`, `process_access`, `registry_set`, `network_connection`,
`create_remote_thread`, `pipe_created`, `file_event`, `image_load` and the others), the PowerShell categories
(`ps_script`, `ps_module`, `ps_classic_start`) to their channels and event IDs to the Sysmon channel and their
event IDs, `process_creation` also to Security 4688 (with `NewProcessName` read as `Image` and
`ParentProcessName` as `ParentImage`), services (`security`, `system`, `powershell`, `wmi`, `taskscheduler` and
others) to their channels. A rule only ever sees the events of its log source, in both evaluators.

## Hunting (`hunt.py`, `analysis.py`)

Every archive is one task for a process pool; each worker loads the rule sets once (its initializer), reads its
archive, groups the events by log source and runs every rule with dac and, with `--reference`, with pySigma. A task
returns counts and matching positions only, so memory stays flat. `analysis.py` turns the results into the summary:
datasets, rules fired, alerts, detection per ATT&CK technique (through `datasets.related`, which uses `attack.current`
on both sides), detection by tactic folder, the noisiest rules and the agreement between evaluators. `report.py`
writes Markdown and the figure from the JSON alone, so `dac render` reproduces any report.

## ATT&CK (`attack.py`, `attack.json`)

`attack.json` (50 KB) is generated from MITRE's STIX bundle by `tools/make_attack.py`: 15 tactics, 706 techniques
with names and tactics, 149 revoked IDs with their replacement, 12 deprecated IDs. `current()` follows revocation
chains; `problem()` says why an ID should not be used. The linter and the hunt both rely on it.

## Pack checks (`pack.py`)

For every `*.yml` under the folder: the YAML parses, the house style holds (see the README), the rule compiles in dac
and converts in pySigma, ids and titles are unique, and `<name>.test.yml` exists with at least one `match` and one
`nomatch` event. Each test event goes through log-source selection and both evaluators; a test passes only when both
give the expected answer.

## Speed

The evaluator is plain Python: about 300,000 rule-event checks a second on one core, against about 2.4 million for
SQLite's C engine running pySigma's queries. The hunt uses every CPU through the process pool, evaluates each rule
only on its log source's events (a `process_creation` rule never looks at a Security logon), and compiles every
pattern once.
