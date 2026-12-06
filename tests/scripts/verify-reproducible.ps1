<#
.SYNOPSIS
    Build the same configuration twice and compare the artifacts byte for byte.

.DESCRIPTION
    Reproducibility is a property of the whole chain, not of a flag: the compiler, the archiver, the
    linker and the resource compiler all get a chance to write a timestamp or an absolute path. The only
    honest test is to build twice from the same configuration and compare hashes.

    Two builds in separate directories, same config.json, SHA-256 compared. A mismatch prints both
    hashes and where they differ in size, which is usually enough to name the culprit (a timestamp, a
    build-id, or an embedded path).

.EXAMPLE
    pwsh -File tests/scripts/verify-reproducible.ps1
    pwsh -File tests/scripts/verify-reproducible.ps1 -ConfigJson path\to\config.json
#>
[CmdletBinding()]
param(
    [string]$ConfigJson,
    [string]$Toolchain,
    [string]$OutDir = "",
    # Extra cmake -D arguments for channels that need them, semicolon separated. A [string[]] parameter
    # does not survive "powershell -File": every element arrives comma-joined as one string.
    [string]$Extra = ""
)

$ErrorActionPreference = 'Continue'
$repo = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
if (-not $OutDir) { $OutDir = Join-Path $repo 'build\reproducibility' }
$cmake = (Get-Command cmake -ErrorAction SilentlyContinue).Source
if (-not $cmake) { Write-Host 'cmake not on PATH' -ForegroundColor Red; exit 1 }

if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Children need a writable temp; the build tree is the one place we know is writable here.
$tmp = Join-Path $repo 'build\tmp'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$env:TEMP = $tmp; $env:TMP = $tmp
$env:MSBUILDDISABLENODEREUSE = '1'

function Build-Once {
    param([string]$Dir, [string]$Log)
    $args = @('-S', $repo, '-B', $Dir, '-G', 'Visual Studio 17 2022', '-A', 'x64', '-DBUILD_TESTING=OFF')
    if ($ConfigJson) { $args += "-DSLIVER_CONFIG_JSON=$ConfigJson" }
    if ($Toolchain) {
        $args = @('-S', $repo, '-B', $Dir, '-G', 'Ninja', '-DBUILD_TESTING=OFF',
            "-DCMAKE_TOOLCHAIN_FILE=$Toolchain")
        if ($ConfigJson) { $args += "-DSLIVER_CONFIG_JSON=$ConfigJson" }
    }
    if ($Extra) { foreach ($extra in ($Extra -split ';')) { if ($extra.Trim()) { $args += $extra.Trim() } } }
    & $cmake @args *> $Log
    if ($LASTEXITCODE -ne 0) { return $null }
    & $cmake --build $Dir --config Release *>> $Log
    if ($LASTEXITCODE -ne 0) { return $null }
    $exe = Join-Path $Dir 'bin\implant.exe'
    if (-not (Test-Path $exe)) { $exe = Join-Path $Dir 'bin\implant' }
    if (-not (Test-Path $exe)) { return $null }
    return $exe
}

Write-Host 'build 1/2' -ForegroundColor Cyan
$a = Build-Once -Dir (Join-Path $OutDir 'a') -Log (Join-Path $OutDir 'a.log')
Write-Host 'build 2/2' -ForegroundColor Cyan
$b = Build-Once -Dir (Join-Path $OutDir 'b') -Log (Join-Path $OutDir 'b.log')

if (-not $a -or -not $b) {
    Write-Host 'FAIL: a build did not produce an artifact' -ForegroundColor Red
    foreach ($log in @('a.log', 'b.log')) {
        $path = Join-Path $OutDir $log
        if (Test-Path $path) {
            $tail = Get-Content $path -Tail 6 | Out-String
            Write-Host "--- $log ---`n$tail"
        }
    }
    exit 1
}

$ha = (Get-FileHash $a -Algorithm SHA256).Hash
$hb = (Get-FileHash $b -Algorithm SHA256).Hash
$sa = (Get-Item $a).Length
$sb = (Get-Item $b).Length

Write-Host ''
Write-Host ("build 1: {0} bytes  {1}" -f $sa, $ha)
Write-Host ("build 2: {0} bytes  {1}" -f $sb, $hb)

if ($ha -eq $hb) {
    Write-Host 'REPRODUCIBLE: identical bytes' -ForegroundColor Green
    exit 0
}

Write-Host ("NOT REPRODUCIBLE: sizes differ by {0} bytes" -f ($sb - $sa)) -ForegroundColor Red
# Where do they first differ? A timestamp sits near the start; a path or build-id sits further in.
$bytesA = [System.IO.File]::ReadAllBytes($a)
$bytesB = [System.IO.File]::ReadAllBytes($b)
$limit = [Math]::Min($bytesA.Length, $bytesB.Length)
$first = -1
for ($i = 0; $i -lt $limit; $i++) {
    if ($bytesA[$i] -ne $bytesB[$i]) { $first = $i; break }
}
if ($first -ge 0) {
    Write-Host ("first difference at offset 0x{0:X}" -f $first)
} else {
    Write-Host 'common prefix identical; the difference is appended data'
}
exit 1
