# tests/scripts/check-all.ps1 - one command that reproduces the release gate.
#
#   .\tests\scripts\check-all.ps1                 # ctest + three harnesses + size gate
#   .\tests\scripts\check-all.ps1 -WithSoak       # also runs a short four-channel soak
#   .\tests\scripts\check-all.ps1 -Build          # rebuild first
#
# Every step prints its own verdict and the script exits non-zero if any step failed, so a
# release is "run this and look at the exit code" instead of a checklist.
param(
  [string]$BuildDir = "build/msvc-x64",
  [switch]$Build,
  [switch]$WithSoak,
  [int]$SoakMinutes = 2,
  [int]$MaxBytes = 700000,
  [int]$BasePort = 9990
)
$ErrorActionPreference = "Continue"
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Push-Location $repo
$failures = New-Object System.Collections.Generic.List[string]

function Step([string]$name, [scriptblock]$body) {
  Write-Host ""
  Write-Host "=== $name ===" -ForegroundColor Cyan
  & $body
  if ($LASTEXITCODE -ne 0) {
    Write-Host "FAILED: $name (exit $LASTEXITCODE)" -ForegroundColor Red
    $script:failures.Add($name)
  } else {
    Write-Host "ok: $name" -ForegroundColor Green
  }
}

$env:GOPROXY = "off"
Get-Process sliver-server, gzipfix, mockdns, mtls-testserver -ErrorAction SilentlyContinue |
  Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

if ($Build) {
  Step "cmake build" { & cmake --build $BuildDir --config Release }
}

Step "ctest" { & ctest --test-dir $BuildDir -C Release }

Step "inject-config-selftest" {
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\inject-config-selftest.ps1 -Port ($BasePort + 1)
}

Step "http-stub-selftest" {
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\http-stub-selftest.ps1 -Port ($BasePort + 3) -ShellBurst
}

Step "dns-stub-selftest" {
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\dns-stub-selftest.ps1 -Port ($BasePort + 20)
}

Step "size gate" {
  $report = & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\size-report.ps1 2>&1
  $report | Select-String -Pattern "session :|beacon  :" | ForEach-Object { Write-Host $_.Line }
  $bad = $report | Select-String -Pattern "(\d{1,3}(,\d{3})*|\d+) bytes" | ForEach-Object {
    [int]([regex]::Match($_.Line, "([\d,]+) bytes").Groups[1].Value -replace ",", "")
  } | Where-Object { $_ -gt $MaxBytes }
  if ($bad) {
    Write-Host ("artifact larger than the {0} byte budget" -f $MaxBytes) -ForegroundColor Red
    $global:LASTEXITCODE = 1
  } else {
    $global:LASTEXITCODE = 0
  }
}

if ($WithSoak) {
  Step "soak (four channels)" {
    & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\soak.ps1 -All -Minutes $SoakMinutes
  }
}

Pop-Location
Write-Host ""
if ($failures.Count -gt 0) {
  Write-Host ("CHECK-ALL FAILED: " + ($failures -join ", ")) -ForegroundColor Red
  exit 1
}
Write-Host "CHECK-ALL PASSED" -ForegroundColor Green
exit 0
