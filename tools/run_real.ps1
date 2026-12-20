# The real measurements, in Docker (no network, read-only root, no capabilities; data mounted read-only):
#  1. the rule pack of this repository, linted and tested through both evaluators;
#  2. SigmaHQ's rules against SigmaHQ's regression events;
#  3. the pack and every Windows rule of SigmaHQ over every Windows dataset of Security-Datasets, both evaluators.
# Run .\tools\get_data.ps1 first. Usage: .\tools\run_real.ps1 [-Workers <CPUs>] [-Out results]
param(
    [int]$Workers = [int]$env:NUMBER_OF_PROCESSORS,
    [string]$Out = "results",
    [string]$SigmaTag = "r2026-07-01"
)
$ErrorActionPreference = "Continue"
if (-not (Test-Path data\sigma\rules\windows) -or -not (Test-Path data\security-datasets\datasets\atomic\windows)) {
    Write-Host "run .\tools\get_data.ps1 first"; exit 1
}
if ($Workers -lt 1) { $Workers = 1 }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$outFull = (Resolve-Path -LiteralPath $Out).Path
$dataFull = (Resolve-Path -LiteralPath data).Path
$rulesFull = (Resolve-Path -LiteralPath rules).Path
$otrf = (git -C data\security-datasets log -1 --format=%h)

docker build -t dac .
if ($LASTEXITCODE -ne 0) { Write-Host "docker build failed"; exit 1 }
$run = @("run", "--rm", "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--network", "none",
         "-v", "${dataFull}:/in:ro", "-v", "${rulesFull}:/rules:ro", "-v", "${outFull}:/out", "dac")

Write-Host "== 1. rule pack =="
docker @run check /rules --out /out
Write-Host "== 2. SigmaHQ regression events =="
docker @run regression /in/sigma --out /out
Write-Host "== 3. hunt: pack and SigmaHQ $SigmaTag over Security-Datasets $otrf, $Workers processes (several minutes; a line every 20 datasets) =="
docker @run hunt --rules pack=/rules --rules "sigmahq-$SigmaTag=/in/sigma/rules/windows" `
    --data /in/security-datasets/datasets/atomic/windows --metadata /in/security-datasets/datasets/atomic/_metadata `
    --reference --workers $Workers --name "Security-Datasets (OTRF) $otrf, Windows atomic" --out /out
if ($LASTEXITCODE -ne 0) { Write-Host "hunt failed (exit code $LASTEXITCODE)"; exit 1 }
Write-Host "Done. Send me everything in $Out (pack.json, regression.json, hunt.json, hunt.md, hunt.png and the .md files) and the lines printed above."
