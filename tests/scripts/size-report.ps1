# size-report.ps1 - build the same configuration as session and beacon, report sizes.
#
# F2 prunes the session scheduler from beacon builds (a beacon artifact never runs
# it). This script makes that difference measurable instead of anecdotal, and can
# fail a size budget:
#
#   pwsh -File tests/scripts/size-report.ps1
#   pwsh -File tests/scripts/size-report.ps1 -MaxBytes 900000
param(
  [string]$Config = "",
  [int]$MaxBytes = 0,
  [switch]$KeepWork
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
if ($Config -eq "") { $Config = Join-Path $root "config\dev.json" }
if (-not (Test-Path $Config)) { throw "config not found: $Config" }
$build = Join-Path $root "build"
$work = Join-Path $build "size-report"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $work | Out-Null

$base = Get-Content $Config -Raw | ConvertFrom-Json

function Build-Mode([string]$mode, [bool]$beacon) {
  $cfg = $base | ConvertTo-Json -Depth 20 | ConvertFrom-Json
  $cfg.beacon = $beacon
  if ($beacon) {
    if (-not $cfg.beacon_interval_ns -or $cfg.beacon_interval_ns -le 0) {
      $cfg.beacon_interval_ns = 5000000000
    }
    $cfg.beacon_jitter_ns = 0
  } else {
    $cfg.beacon_interval_ns = 0
    $cfg.beacon_jitter_ns = 0
  }
  $cfgPath = Join-Path $work "$mode.json"
  $json = $cfg | ConvertTo-Json -Depth 20
  [IO.File]::WriteAllText($cfgPath, $json, (New-Object Text.UTF8Encoding($false)))
  $dir = Join-Path $work $mode
  & cmake -S $root -B $dir -G "Visual Studio 17 2022" -A x64 `
      "-DSLIVER_CONFIG_JSON=$cfgPath" -DIMPLANT_FORMAT=exe -DBUILD_TESTING=OFF 2>&1 |
    Select-String -Pattern "build mode" | ForEach-Object { Write-Host "    $($_.Line.Trim())" }
  if ($LASTEXITCODE -ne 0) { throw "cmake configure failed ($mode)" }
  & cmake --build $dir --config Release 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "cmake build failed ($mode)" }
  $exe = Join-Path $dir "bin\implant.exe"
  if (-not (Test-Path $exe)) { throw "artifact missing ($mode)" }
  return (Get-Item $exe).Length
}

Write-Host "==> building session and beacon artifacts (config: $Config)"
$sessionBytes = Build-Mode "session" $false
$beaconBytes = Build-Mode "beacon" $true

Write-Host ""
Write-Host "==> size report"
Write-Host ("    session : {0,8:N0} bytes" -f $sessionBytes)
Write-Host ("    beacon  : {0,8:N0} bytes" -f $beaconBytes)
$delta = $sessionBytes - $beaconBytes
if ($delta -gt 0) {
  Write-Host ("    pruning the session scheduler saves {0:N0} bytes on beacon builds" -f $delta)
} else {
  Write-Host ("    beacon is {0:N0} bytes larger (unexpected: the session scheduler should be pruned)" -f (-$delta))
}

if ($MaxBytes -gt 0) {
  if ($sessionBytes -gt $MaxBytes -or $beaconBytes -gt $MaxBytes) {
    throw "size budget exceeded (max $MaxBytes bytes)"
  }
  Write-Host "    size budget ok (<= $MaxBytes bytes)"
}
if (-not $KeepWork) { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
