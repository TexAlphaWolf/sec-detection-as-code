# Contributing

Thank you for taking the time to help.

## Setup

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Before opening a pull request

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov
dac check rules
```

All five must pass; CI runs the same commands on Python 3.11 to 3.14, on Linux, Windows and macOS, and builds the
Docker image.

## Adding a rule to the pack

1. Put the rule in `rules/<tactic>/<name>.yml`, with a lowercase name and underscores, a new lowercase UUIDv4 `id`,
   `status`, `level`, `date` (YYYY-MM-DD), ATT&CK tactic and technique tags and a `falsepositives` list.
2. Add `<name>.test.yml` next to it with at least one event that must match and one that must not.
3. Run `dac check rules`: the linter, both evaluators and the tests must report no findings.

## Changes to the evaluator

The evaluator must give the same answer as pySigma's SQLite backend. Add a case to `tests/test_sigma.py` (the
`verdicts` helper checks both evaluators) and run the larger fuzz configuration:

```bash
DAC_FUZZ_RULES=3000 DAC_FUZZ_SEED=11 pytest tests/test_fuzz.py
```

## Commit messages

Short imperative subject line in English ("Add Kerberoasting rule"), with a body when the reason is not obvious.
