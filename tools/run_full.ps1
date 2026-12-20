# The benchmark and the differential test on your own computer, in Docker (no network, read-only root, no capabilities).
# Usage: .\tools\run_full.ps1 [-Sizes 100x1000,500x2000] [-Repeat 3] [-FuzzRules 3000] [-Out results]
param(
    [string]$Sizes = "100x1000,500x2000",
    [int]$Repeat = 3,
    [int]$FuzzRules = 3000,
    [string]$Out = "results"
)
$ErrorActionPreference = "Continue"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$outFull = (Resolve-Path -LiteralPath $Out).Path
docker build -t dac .
if ($LASTEXITCODE -ne 0) { Write-Host "docker build failed"; exit 1 }
Write-Host "== bench ($Sizes rules x events, $Repeat runs each; $FuzzRules random rules compared) =="
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --network none -v "${outFull}:/out" dac bench --sizes $Sizes --repeat $Repeat --fuzz-rules $FuzzRules --out /out
if ($LASTEXITCODE -ne 0) { Write-Host "bench failed (exit code $LASTEXITCODE)"; exit 1 }
Write-Host "Done. Send me $Out\bench.json and $Out\bench.md."
