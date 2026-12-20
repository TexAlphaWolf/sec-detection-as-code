# Limitations

## What dac does not evaluate

- **Aggregations and correlations.** `| count() by ...` conditions and Sigma correlation rules are refused with an
  error. No rule of the pack uses them, and all 2,403 SigmaHQ Windows rules loaded without them.
- **Log sources outside Windows host logs.** 50 of SigmaHQ's 2,403 Windows rules name a log source dac does not map
  (9 categories, 40 services, 1 with neither), so they never see an event and are listed in the report.
- **Field mapping.** Events are matched under the field names they have. Sysmon and Security events follow the names
  Sigma uses; Security 4688 is aliased to Sysmon's `Image`/`ParentImage`. Other sources (an EDR, a SIEM's own schema)
  would need a mapping first.
- **Placeholders** (`%Admins%` style values expanded by a pipeline) are not expanded.

## Where dac and pySigma could still differ

The comparisons found no difference on real data, but they rest on choices worth knowing:

- **The reference harness.** pySigma's SQLite backend writes queries for a table where every value is text in a
  case-insensitive column, with a full-text column for keywords. dac's harness builds exactly that. A table with typed
  columns gives other answers (`LogonType = '9'` against an integer 9), which is the backend's contract, not a bug in
  either evaluator.
- **windash.** pySigma's core expands only a `-` or `/` that starts a word (`\B[-/]\b`, at most three). The SQLite
  backend expands every dash character of a value when there are at most three, and falls back to the core rule
  otherwise. dac follows the backend, since that is what it is compared with; on a value such as `/` alone the core
  rule and the backend disagree, and so would dac and another pySigma backend.
- **Keywords and wildcards.** The backend searches keywords in one text made of every field joined by newlines, so a
  keyword with a wildcard (`a*b`) can match across two fields. dac searches each field. The random test therefore
  generates keywords without wildcards; no rule of the pack or of SigmaHQ's regression samples depends on the
  difference.
- **Random coverage.** The differential test draws modifiers, values and conditions from a fixed generator. Seeds 1,
  2, 3 and 11 with up to 3,000 rules found nothing after the fixes above; that is evidence, not proof.

## What the detection numbers mean

- **A detection is a rule of the right technique firing somewhere in the recording**, not the right event: an alert
  on the attacker's first command and an alert on an unrelated event of the same technique count the same.
- **Labels are the dataset authors'.** A recording labelled with one technique often contains others (discovery before
  lateral movement, a PowerShell start); alerts for those count as alerts, not detections.
- **Lab recordings, not production.** The datasets are short (68 to 79,896 events), made on lab machines with Sysmon,
  and contain little ordinary activity, so the noise figures say which rules fire on lab background and set-up
  steps, not what a real network would produce. A real false-positive rate needs real benign data.
- **ATT&CK versions.** Revoked techniques are mapped to their replacement (MITRE's `revoked-by` relations). Techniques
  that were split or merged without a revocation, or a rule set tagged with a newer ATT&CK than 20.1, are compared as
  they are.

## Speed

dac's evaluator is pure Python and about 8 times slower than SQLite running pySigma's queries. That is a choice for
readability and for an implementation independent of pySigma; the process pool and per-log-source filtering keep the
full hunt at a few minutes.
