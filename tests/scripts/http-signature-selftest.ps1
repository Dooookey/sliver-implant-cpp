# http-signature-selftest.ps1 - the downstream signature rule, both ways.
#
# The listener signs what it encrypts (server/cryptography CipherContext.Encrypt
# prepends a 74 byte minisign raw signature) and the Go implant refuses a body it
# cannot verify (implant CipherContext.Decrypt). This script proves the C port does
# the same, in the order that makes the check meaningful:
#
#   1. negative: the stub answers with an unverifiable header -> the implant must
#      drop the body and never dispatch the task ("signature invalid" in its log);
#   2. positive: the stub signs with the key the build was configured with -> the
#      task is dispatched and its result comes back.
#
#   pwsh -File tests/scripts/http-signature-selftest.ps1
param(
  [int]$NegativePort = 9811,
  [int]$PositivePort = 9812,
  [string]$Encoder = "BASE64"
)

$ErrorActionPreference = "Stop"
$selftest = Join-Path $PSScriptRoot "http-stub-selftest.ps1"
$shell = (Get-Process -Id $PID).Path
if (-not $shell) { $shell = "powershell.exe" }

$results = @()

Write-Host ""
Write-Host "=============== phase 1: unsigned poll body must be rejected ==============="
& $shell -NoProfile -ExecutionPolicy Bypass -File $selftest -Port $NegativePort -Encoder $Encoder -UnsignedBody
$results += [pscustomobject]@{ Phase = "reject unsigned body"; Ok = ($LASTEXITCODE -eq 0) }

Write-Host ""
Write-Host "=============== phase 2: signed poll body must be accepted ================="
& $shell -NoProfile -ExecutionPolicy Bypass -File $selftest -Port $PositivePort -Encoder $Encoder
$results += [pscustomobject]@{ Phase = "accept signed body"; Ok = ($LASTEXITCODE -eq 0) }

Write-Host ""
Write-Host "=============== signature summary ==============="
foreach ($r in $results) {
  Write-Host ("  {0,-22} {1}" -f $r.Phase, $(if ($r.Ok) { "PASS" } else { "FAIL" }))
}
$failed = @($results | Where-Object { -not $_.Ok })
if ($failed.Count -ne 0) { throw "http signature selftest failed: $($failed.Phase -join ', ')" }
Write-Host "==> http signature selftest passed (unsigned rejected, signed accepted)"
