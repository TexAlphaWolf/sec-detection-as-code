# Download the two public sources into .\data (ignored by git): SigmaHQ's rules at a fixed release, and the Windows part of
# Security-Datasets (OTRF). Needs git. About 130 MB for the datasets.
# core.longpaths: some SigmaHQ regression files are deeper than the old 260-character Windows path limit.
# Some antivirus products look twice at recorded attack logs; they are JSON text in zip files, not programs.
# Usage: .\tools\get_data.ps1 [-SigmaTag r2026-07-01]
param([string]$SigmaTag = "r2026-07-01")
$ErrorActionPreference = "Continue"
New-Item -ItemType Directory -Force -Path data | Out-Null

if (-not (Test-Path data\sigma)) {
    git -c core.longpaths=true clone --quiet --depth 1 --branch $SigmaTag https://github.com/SigmaHQ/sigma.git data\sigma
    if ($LASTEXITCODE -ne 0) { Remove-Item -Recurse -Force data\sigma -ErrorAction SilentlyContinue; Write-Host "could not download SigmaHQ"; exit 1 }
}
if (-not (Test-Path data\security-datasets)) {
    git -c core.longpaths=true clone --quiet --depth 1 --filter=blob:none --sparse https://github.com/OTRF/Security-Datasets.git data\security-datasets
    if ($LASTEXITCODE -ne 0) { Remove-Item -Recurse -Force data\security-datasets -ErrorAction SilentlyContinue; Write-Host "could not download Security-Datasets"; exit 1 }
    git -C data\security-datasets -c core.longpaths=true sparse-checkout set datasets/atomic/windows datasets/atomic/_metadata
    if ($LASTEXITCODE -ne 0) { Remove-Item -Recurse -Force data\security-datasets -ErrorAction SilentlyContinue; Write-Host "could not check out the Windows datasets"; exit 1 }
}
$sigma = (git -C data\sigma log -1 --format=%h)
$otrf = (git -C data\security-datasets log -1 --format=%h)
$zips = (Get-ChildItem data\security-datasets\datasets\atomic\windows -Recurse -Filter *.zip).Count
Write-Host "SigmaHQ $SigmaTag ($sigma), Security-Datasets $otrf with $zips archives: ready in .\data"
