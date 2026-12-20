# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's
[private vulnerability reporting](https://github.com/TexAlphaWolf/sec-detection-as-code/security/advisories/new)
for this repository instead. Describe the problem, how to reproduce it and the version you used; you will get an
answer within a week.

## What this tool does with your data

- `dac` reads rule files and event logs from local folders only. It opens archives (zip, tar.gz) in memory and never
  extracts them to disk, so paths inside an archive cannot write outside it.
- It makes no network connection. `tools/get_data.ps1` is the only script that downloads anything (the SigmaHQ rules
  and the OTRF Security-Datasets, with `git`), and it does so only when you run it.
- YAML is loaded with `yaml.safe_load`; regular expressions come from the rules you choose to load, so only load rule
  sets you trust, as with any SIEM.
- The Docker image runs as an unprivileged user (uid 10001) and works with read-only input mounts.

The Security-Datasets contain real attack telemetry (command lines of credential dumping tools and similar). Some
antivirus products flag the archives: they are logs, not executables, and `data/` is ignored by git.
