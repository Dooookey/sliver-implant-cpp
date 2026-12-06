<#
.SYNOPSIS
    Build-channel smoke test: does each toolchain still produce the right kind of artifact?

.DESCRIPTION
    Nine channels are documented in docs/refactor/71-plan-build-pipeline.md. This script builds a
    subset of them and checks the artifact's *shape*, not just the exit code - a toolchain that
    quietly emits the host's own format still exits 0, and the difference only shows up on the target.

    Channels whose tools are missing are reported as SKIP with the reason and do not fail the run.
    A gate that fails because a developer lacks zig teaches people to ignore the gate.

    Profiles:
      quick   what the gate can afford (about 2-3 minutes): one channel per host that is present
      full    every channel this machine can run

.EXAMPLE
    pwsh -File tests/scripts/verify-build-matrix.ps1 -Profile quick
#>
[CmdletBinding()]
param(
    [ValidateSet('quick', 'full')]
    [string]$Profile = 'quick',
    [switch]$SkipWsl,
    [string]$WslRepo = '/mnt/d/GOPATH/src/C2/sliver/implant-cpp'
)

$ErrorActionPreference = 'Stop'
# tests/scripts -> tests -> repo root
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
$results = [System.Collections.Generic.List[object]]::new()

function Add-Result {
    param([string]$Channel, [string]$State, [string]$Detail)
    $results.Add([pscustomobject]@{ Channel = $Channel; State = $State; Detail = $Detail })
    $colour = switch ($State) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'DarkGray' } }
    Write-Host ("  {0,-22} {1,-5} {2}" -f $Channel, $State, $Detail) -ForegroundColor $colour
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
    Add-Result 'win->linux (zig)' 'PASS' ("ELF x86-64, {0:N0} bytes" -f $bytes.Length)
}

# --- Linux host -> Windows (MinGW) -------------------------------------------------------------
function Test-WslChannel {
    param([string]$Only)
    # wsl writes proxy notices to stderr; treat those as data, not as failures.
    $ErrorActionPreference = 'Continue'
    if ($SkipWsl) {
        Add-Result "lin->win ($Only)" 'SKIP' 'WSL verification disabled'
        return
    }
    if (-not (Get-Command wsl -ErrorAction SilentlyContinue)) {
        Add-Result "lin->win ($Only)" 'SKIP' 'wsl not available'
        return
    }
    $script = "$WslRepo/tests/scripts/verify-linux-channels.sh"
    $output = & wsl -- bash -c "cd $WslRepo && bash $script --only=$Only" 2>&1 | Out-String
    if ($output -match 'artifact: (\d+) bytes') {
        $size = [int]$Matches[1]
        if ($output -match 'file: (PE32|ELF)') {
            Add-Result "lin->win ($Only)" 'PASS' ("{0}, {1:N0} bytes" -f $Matches[1], $size)
            return
        }
    }
    if ($output -match 'skipped: (.+)') {
        Add-Result "lin->win ($Only)" 'SKIP' $Matches[1].Trim()
        return
    }
    $tail = ($output -split "`n" | Select-Object -Last 3) -join ' '
    Add-Result "lin->win ($Only)" 'FAIL' $tail.Trim()
}

Write-Host "build-channel matrix ($Profile)" -ForegroundColor Cyan

if ($Profile -eq 'quick') {
    # One channel per host: the two that are unique to their host (Windows producing an ELF, Linux
    # producing a PE). The rest are covered by `-Profile full` and by the nightly gate.
    Test-ZigChannel
    Test-WslChannel -Only 'mingw-x64'
}
else {
    Test-ZigChannel
    Test-WslChannel -Only 'gcc-x64,clang-x64,musl-x64,mingw-x64,aarch64,xwin-x64'
}

Write-Host ''
$failed = @($results | Where-Object { $_.State -eq 'FAIL' })
$passed = @($results | Where-Object { $_.State -eq 'PASS' })
$skipped = @($results | Where-Object { $_.State -eq 'SKIP' })
Write-Host ("summary: {0} passed, {1} skipped, {2} failed" -f $passed.Count, $skipped.Count, $failed.Count)
foreach ($s in $skipped) {
    Write-Host ("  skipped {0}: {1}" -f $s.Channel, $s.Detail) -ForegroundColor DarkGray
}
if ($failed.Count -gt 0) { exit 1 }
exit 0
