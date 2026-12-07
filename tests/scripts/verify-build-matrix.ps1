<#
.SYNOPSIS
    Build-channel matrix: does each toolchain still produce the right kind of artifact, and the same bytes?

.DESCRIPTION
    Builds a subset of the documented channels and checks the artifact's *shape*, then records size and SHA-256
    so consecutive runs can be compared. Shape alone is not enough for a nightly: a channel that starts
    producing different bytes while the header still looks right is the failure nobody notices until release.

    Channels whose tools are missing are reported as SKIP with the reason and do not fail the run. A gate that
    goes red because a developer lacks zig teaches people to ignore the gate.

    Profiles:
      quick   what the gate can afford: one channel per host
      full    every channel this machine can run (used by nightly)

.PARAMETER ReportDir
    Where the JSON reports live. Each run writes <timestamp>-matrix.json and compares against the newest
    earlier one, marking BASELINE (nothing to compare) or CHANGED (same channel, different bytes).

.EXAMPLE
    pwsh -File tests/scripts/verify-build-matrix.ps1 -Profile full -ReportDir build/nightly
#>
[CmdletBinding()]
param(
    [ValidateSet('quick', 'full')]
    [string]$Profile = 'quick',
    [switch]$SkipWsl,
    [string]$WslRepo = '/mnt/d/GOPATH/src/C2/sliver/implant-cpp',
    [string]$ReportDir = ''
)

$ErrorActionPreference = 'Stop'
# tests/scripts -> tests -> repo root
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
if (-not $ReportDir) { $ReportDir = Join-Path $root 'build\nightly' }
$results = [System.Collections.Generic.List[object]]::new()

function Add-Result {
    param([string]$Channel, [string]$State, [string]$Detail, [string]$Bytes = '', [string]$SHA = '')
    $results.Add([pscustomobject]@{
        channel = $Channel; state = $State; detail = $Detail; bytes = $Bytes; sha256 = $SHA
    })
    $colour = switch ($State) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'DarkGray' } }
    $suffix = ''
    if ($Bytes) { $suffix = "  $Bytes bytes" }
    if ($SHA) { $suffix += "  sha $($SHA.Substring(0, [Math]::Min(12, $SHA.Length)))" }
    Write-Host ("  {0,-22} {1,-5} {2}{3}" -f $Channel, $State, $Detail, $suffix) -ForegroundColor $colour
}

function Find-Zig {
    if ($env:SLIVER_ZIG_BIN) {
        $candidate = Join-Path $env:SLIVER_ZIG_BIN 'zig.exe'
        if (Test-Path $candidate) { return $candidate }
    }
    $cmd = Get-Command zig -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Get-Sha([string]$path) {
    if (Test-Path $path) { return (Get-FileHash $path -Algorithm SHA256).Hash.ToLower() }
    return ''
}

# --- Windows host -> Linux (zig) ---------------------------------------------------------------
function Test-ZigChannel {
    # cmake writes warnings to stderr; with ErrorActionPreference=Stop PowerShell would turn those into
    # terminating errors and the exit code below would never be consulted.
    $ErrorActionPreference = 'Continue'
    $zig = Find-Zig
    if (-not $zig) {
        Add-Result 'win->linux (zig)' 'SKIP' 'zig not found (SLIVER_ZIG_BIN or PATH)'
        return
    }
    $cmake = Get-Command cmake -ErrorAction SilentlyContinue
    if (-not $cmake) {
        Add-Result 'win->linux (zig)' 'SKIP' 'cmake not on PATH'
        return
    }
    $dir = Join-Path $root 'build\matrix\zig-linux-x64'
    if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
    $toolchain = Join-Path $root 'cmake\toolchains\windows-zig-linux.cmake'
    # TEMP must be writable by grandchildren; the build tree is the one place this script knows is.
    $tmp = Join-Path $root 'build\tmp'
    New-Item -ItemType Directory -Force $tmp | Out-Null
    $env:TEMP = $tmp; $env:TMP = $tmp

    $log = Join-Path $root 'build\matrix\zig.log'
    New-Item -ItemType Directory -Force (Split-Path $log) | Out-Null
    & $cmake.Source -S $root -B $dir -G Ninja -DBUILD_TESTING=OFF `
        "-DCMAKE_TOOLCHAIN_FILE=$toolchain" -DSLIVER_TARGET_ARCH=amd64 "-DSLIVER_ZIG_BIN=$(Split-Path $zig)" *> $log
    if ($LASTEXITCODE -ne 0) {
        Add-Result 'win->linux (zig)' 'FAIL' ("configure failed; see " + $log)
        return
    }
    & $cmake.Source --build $dir *>> $log
    if ($LASTEXITCODE -ne 0) {
        Add-Result 'win->linux (zig)' 'FAIL' ("build failed; see " + $log)
        return
    }
    $exe = Join-Path $dir 'bin\implant'
    if (-not (Test-Path $exe)) {
        Add-Result 'win->linux (zig)' 'FAIL' 'artifact missing'
        return
    }
    $bytes = [System.IO.File]::ReadAllBytes($exe)
    $isElf = ($bytes[0] -eq 0x7F -and $bytes[1] -eq 0x45 -and $bytes[2] -eq 0x4C -and $bytes[3] -eq 0x46)
    if (-not $isElf) {
        Add-Result 'win->linux (zig)' 'FAIL' 'artifact is not an ELF'
        return
    }
    Add-Result 'win->linux (zig)' 'PASS' 'ELF x86-64' -Bytes $bytes.Length -SHA (Get-Sha $exe)
}

# --- Linux host -> Windows / Linux (WSL) -------------------------------------------------------
function Test-WslChannel {
    param([string]$Only)
    # wsl writes proxy notices to stderr; treat those as data, not as failures.
    $ErrorActionPreference = 'Continue'
    if ($SkipWsl) {
        Add-Result "lin->$Only" 'SKIP' 'WSL verification disabled'
        return
    }
    if (-not (Get-Command wsl -ErrorAction SilentlyContinue)) {
        Add-Result "lin->$Only" 'SKIP' 'wsl not available'
        return
    }
    $script = "$WslRepo/tests/scripts/verify-linux-channels.sh"
    $output = & wsl -- bash -c "cd $WslRepo && bash $script --only=$Only" 2>&1 | Out-String

    # The shell prints one RESULT line per channel; a single aggregated row for "gcc,clang,mingw,..." would
    # lose exactly the per-channel detail the report exists for.
    $rows = [regex]::Matches($output, 'RESULT (\S+) (PASS|FAIL) (\d+) (\S+) (.*)')
    if ($rows.Count -eq 0) {
        if ($output -match 'skipped: (.+)') {
            Add-Result "lin->$Only" 'SKIP' $Matches[1].Trim()
            return
        }
        $tail = ($output -split "`n" | Select-Object -Last 3) -join ' '
        Add-Result "lin->$Only" 'FAIL' $tail.Trim()
        return
    }
    foreach ($row in $rows) {
        $name = $row.Groups[1].Value
        $state = $row.Groups[2].Value
        $bytes = $row.Groups[3].Value
        $sha = $row.Groups[4].Value
        $shape = $row.Groups[5].Value.Trim()
        if ($sha -eq '-') { $sha = '' }
        if ($state -eq 'PASS') {
            Add-Result "lin->$name" 'PASS' $shape -Bytes $bytes -SHA $sha
        } else {
            Add-Result "lin->$name" 'FAIL' $shape
        }
    }
}

# --- reports ------------------------------------------------------------------------------------
function Read-PreviousReport {
    if (-not (Test-Path $ReportDir)) { return $null }
    $previous = Get-ChildItem $ReportDir -Filter '*-matrix.json' -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending | Select-Object -First 1
    if (-not $previous) { return $null }
    try {
        return (Get-Content $previous.FullName -Raw | ConvertFrom-Json)
    } catch {
        Write-Host "  previous report is unreadable ($($previous.Name)); treating this run as a baseline" -ForegroundColor Yellow
        return $null
    }
}

function Write-Report([object]$previous) {
    New-Item -ItemType Directory -Force $ReportDir | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $path = Join-Path $ReportDir "$stamp-matrix.json"

    $previousByChannel = @{}
    if ($previous) {
        foreach ($row in $previous.results) { $previousByChannel[$row.channel] = $row }
    }

    $comparison = foreach ($row in $results) {
        $old = $previousByChannel[$row.channel]
        $verdict = if (-not $previous) { 'BASELINE' }
                   elseif ($row.state -ne 'PASS' -or -not $row.sha256) { 'NO-DIGEST' }
                   elseif (-not $old) { 'NEW' }
                   elseif ($old.sha256 -eq $row.sha256) { 'SAME' }
                   else { 'CHANGED' }
        [pscustomobject]@{
            channel = $row.channel; verdict = $verdict
            sha256 = $row.sha256
            previous_sha256 = if ($old) { $old.sha256 } else { $null }
            bytes = $row.bytes
            previous_bytes = if ($old) { $old.bytes } else { $null }
        }
    }

    $report = [pscustomobject]@{
        version = 1
        profile = $Profile
        host = "$([System.Environment]::OSVersion.VersionString)"
        generated_at = (Get-Date).ToString('o')
        results = $results
        comparison = $comparison
    }
    $report | ConvertTo-Json -Depth 6 | Set-Content -Path $path -Encoding UTF8
    return [pscustomobject]@{ path = $path; comparison = $comparison }
}

Write-Host "build-channel matrix ($Profile)" -ForegroundColor Cyan

if ($Profile -eq 'quick') {
    # One channel per host: the two that are unique to their host (Windows producing an ELF, Linux producing a
    # PE). The rest are covered by -Profile full (nightly).
    Test-ZigChannel
    Test-WslChannel -Only 'mingw-x64'
}
else {
    Test-ZigChannel
    Test-WslChannel -Only 'gcc-x64,clang-x64,musl-x64,mingw-x64,mingw-x86,aarch64,xwin-x64'
}

$previous = Read-PreviousReport
$written = Write-Report $previous

Write-Host ''
Write-Host 'comparison with the previous run:' -ForegroundColor Cyan
foreach ($row in $written.comparison) {
    $colour = switch ($row.verdict) { 'CHANGED' { 'Yellow' } 'NEW' { 'DarkGray' } 'BASELINE' { 'DarkGray' } default { 'Green' } }
    $detail = if ($row.verdict -eq 'CHANGED') {
        "$($row.previous_bytes) -> $($row.bytes) bytes"
    } else { '' }
    Write-Host ("  {0,-22} {1,-10} {2}" -f $row.channel, $row.verdict, $detail) -ForegroundColor $colour
}
Write-Host "report: $($written.path)" -ForegroundColor DarkGray

$failed = @($results | Where-Object { $_.state -eq 'FAIL' })
$skipped = @($results | Where-Object { $_.state -eq 'SKIP' })
$changed = @($written.comparison | Where-Object { $_.verdict -eq 'CHANGED' })

Write-Host ''
Write-Host ("summary: {0} passed, {1} skipped, {2} changed, {3} failed" -f
    @($results | Where-Object { $_.state -eq 'PASS' }).Count, $skipped.Count, $changed.Count, $failed.Count)
foreach ($s in $skipped) { Write-Host ("  skipped {0}: {1}" -f $s.channel, $s.detail) -ForegroundColor DarkGray }

# CHANGED is a signal, not a failure: a toolchain upgrade changes bytes legitimately.
if ($failed.Count -gt 0) { exit 1 }
exit 0
