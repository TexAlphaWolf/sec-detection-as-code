# End to end inside the image, from Windows PowerShell: the rule pack is linted and tested, the differential test runs,
# an invented Security-Datasets tree is written and hunted with both evaluators, a report is rebuilt exactly from its
# JSON, and the benchmark runs small (read-only root, no capabilities, no network). Needs Docker Desktop.
# Usage: .\tools\docker_e2e.ps1 [-Image dac]
param([string]$Image = "dac")
$ErrorActionPreference = "Stop"

$vol = "dac-e2e-$(Get-Random)"
$base = @("--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--network", "none")
$secure = $base + @("-v", "${vol}:/data")

# Windows PowerShell 5.1 turns a program's message on stderr into an error under "Stop" (and dac writes its progress
# there): every command runs with errors not terminating, and only its exit code and standard output are looked at.
function Invoke-DacCode([int[]]$Allowed, [string[]]$Mounts, [string[]]$DacArgs) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = docker run --rm @Mounts $Image @DacArgs 2>$null
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    if ($Allowed -notcontains $code) { throw "dac $DacArgs exited with $code : $out" }
    ($out | Out-String)
}
function Invoke-Dac([string[]]$DacArgs) { Invoke-DacCode @(0) $secure $DacArgs }
function Read-Volume($path) {
    $out = docker run --rm --entrypoint cat -v "${vol}:/data" $Image $path 2>$null
    if ($LASTEXITCODE -ne 0) { throw "cannot read $path" }
    ($out | Out-String)
}
function Assert-Contains($text, $needle) { if ($text -notmatch [regex]::Escape($needle)) { throw "expected '$needle' in: $text" } }

try {
    docker volume create $vol | Out-Null
    docker run --rm --user 0 -v "${vol}:/data" --entrypoint chown $Image 10001 /data
    if ($LASTEXITCODE -ne 0) { throw "could not prepare the volume" }

    Assert-Contains (Invoke-Dac @("check", "/app/rules")) "25 rules, 64 test events, 0 failed, 0 findings, 23 ATT&CK techniques"
    Assert-Contains (Invoke-Dac @("fuzz", "--rules", "300", "--events", "150")) " 0 disagreements"
    Assert-Contains (Invoke-Dac @("demo", "/data/demo")) "5 invented attacks, 37 events"
    $h = Invoke-Dac @("hunt", "--rules", "pack=/app/rules", "--data", "/data/demo/atomic/windows", "--metadata", "/data/demo/atomic/_metadata", "--reference", "--workers", "2", "--name", "demo", "--out", "/data/r")
    Assert-Contains $h "pack: 25 rules (25 with a Windows log source here); 7 fired, 7 alerts in 4 datasets; detected 4 of 5 recorded attacks"
    Assert-Contains $h "same matches on 7 of 7 rule-dataset pairs"
    $md = Read-Volume "/data/r/hunt.md"
    Invoke-Dac @("render", "/data/r/hunt.json", "-o", "/data/r/again.md") | Out-Null
    if ((Read-Volume "/data/r/again.md") -ne $md) { throw "the report rebuilt from the JSON is not identical" }

    # the data mounted read-only, the way the real datasets are read
    $ro = $base + @("-v", "${vol}:/in:ro")
    Assert-Contains (Invoke-DacCode @(0) $ro @("hunt", "--rules", "pack=/app/rules", "--data", "/in/demo/atomic/windows")) "7 alerts in 4 datasets"

    Invoke-Dac @("bench", "--sizes", "20x100", "--repeat", "1", "--fuzz-rules", "100", "--fuzz-events", "50", "--out", "/data/bench") | Out-Null
    Invoke-DacCode @(2) $secure @("hunt", "--rules", "pack=/nope", "--data", "/data/demo") | Out-Null
    Write-Host "docker end-to-end: OK"
}
finally {
    $ErrorActionPreference = "Continue"
    docker volume rm -f $vol 2>&1 | Out-Null
}
