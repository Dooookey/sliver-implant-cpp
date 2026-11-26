# http-encoder-selftest.ps1 - the HTTP session encoder matrix, offline.
#
# For every codec the C port implements this pins the codec at build time
# (-DSLIVER_HTTP_ENCODER), hands the listener stub the matching id -> codec map
# (STUB_ENC_MAP) and runs the full handshake/post/result flow. Each codec gets its
# own port and its own build directory, so a codec mismatch or a stale object file
# cannot be masked by a previous run.
#
#   pwsh -File tests/scripts/http-encoder-selftest.ps1
#   pwsh -File tests/scripts/http-encoder-selftest.ps1 -Encoders HEX,BASE32
#
# AUTO is the shipping default (base64 -> hex -> base32 -> nop at run time); it is
# included as a control because the configuration below carries an id for base64.
param(
  [int]$BasePort = 9801,
  [string[]]$Encoders = @("AUTO", "NOP", "BASE64", "HEX", "BASE32", "GZIP")
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$selftest = Join-Path $PSScriptRoot "http-stub-selftest.ps1"
$shell = (Get-Process -Id $PID).Path
if (-not $shell) { $shell = "powershell.exe" }

$results = @()
$port = $BasePort
foreach ($enc in $Encoders) {
  Write-Host ""
  Write-Host "================ HTTP encoder: $enc (port $port) ================"
  & $shell -NoProfile -ExecutionPolicy Bypass -File $selftest -Port $port -Encoder $enc
  $ok = ($LASTEXITCODE -eq 0)
  $results += [pscustomobject]@{ Encoder = $enc; Port = $port; Ok = $ok }
  if (-not $ok) { Write-Host "    FAILED: $enc (exit $LASTEXITCODE)" }
  $port++
}

Write-Host ""
Write-Host "================ encoder matrix summary ================"
foreach ($r in $results) {
  $state = if ($r.Ok) { "PASS" } else { "FAIL" }
  Write-Host ("  {0,-7} {1}" -f $r.Encoder, $state)
}

$failed = @($results | Where-Object { -not $_.Ok })
if ($failed.Count -ne 0) {
  throw "http encoder matrix failed: $($failed.Encoder -join ', ')"
}
Write-Host "==> http encoder matrix passed ($($results.Count) codecs)"
