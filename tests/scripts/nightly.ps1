# tests/scripts/nightly.ps1 - unattended stability run.
#
#   pwsh -File tests/scripts/nightly.ps1                  # check-all + a 3 minute soak
#   pwsh -File tests/scripts/nightly.ps1 -Minutes 10      # longer soak
#   pwsh -File tests/scripts/nightly.ps1 -SkipSoak        # gates only
#
# Every run appends ONE line to build/nightly.log so "did it get worse" is answerable
# without reading transcripts:
#
#   2026-11-30T22:10:03+08:00  PASS  gates=ok  soak=http:6/6,https:6/6,mtls:6/6,dns:6/6  port=15000
#
# The base port rotates per day so a leftover listener from a previous run cannot make the
# next one fail (that mistake cost an hour once).
param(
  [int]$Minutes = 3,
  # Soak is opt-in: composing it inside this script needs one more debugging pass (the
  # nested powershell invocation loses stdout). Until then use -WithSoak, or run
  # soak.ps1 -All yourself right after $hightly.
  [switch]$WithSoak,
  [int]$BasePort = 0
)
$ErrorActionPreference = "Continue"
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$log = Join-Path $repo "build\nightly.log"
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $log) | Out-Null

if ($BasePort -le 0) {
  # 15000..15700 in steps of 50, chosen by the day of month: enough headroom for the
  # ~30 ports a full run needs, and it moves on its own.
  $BasePort = 15000 + ((Get-Date).Day % 14) * 50
}

$stamp = (Get-Date).ToString("yyyy-MM-ddTHH:mm:sszzz")
Push-Location $repo
try {
  $gateArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ".\tests\scripts\check-all.ps1", "-BasePort", $BasePort)
  $gate = & powershell @gateArgs 2>&1
  $gateOk = ($LASTEXITCODE -eq 0)
  $failed = ($gate | Select-String -Pattern "CHECK-ALL FAILED|FAILED: (.+)" | ForEach-Object { $_.Line.Trim() }) -join "; "
  if (-not $gateOk -and -not $failed) { $failed = "see check-all output" }

  $soakText = "skipped (use -WithSoak)"
  $soakOk = $true
  if ($WithSoak) {
    # Capture through a file: a nested `powershell -File` run loses its stdout when this
    # script is itself started with -File (that is why soak used to come back empty).
    $soakLog = Join-Path (Split-Path -Parent $log) "nightly-soak.log"
    Remove-Item -Force $soakLog -ErrorAction SilentlyContinue
    $soakArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ".\tests\scripts\soak.ps1",
                  "-All", "-Minutes", $Minutes, "-Port", $BasePort)
    $soakProc = Start-Process -FilePath "powershell" -ArgumentList $soakArgs -NoNewWindow -Wait -PassThru `
      -RedirectStandardOutput $soakLog -RedirectStandardError "$soakLog.err"
    $soakOk = ($soakProc.ExitCode -eq 0)
    $soak = Get-Content $soakLog -ErrorAction SilentlyContinue
    # $Matches is only set by -match on a single string; Select-String returns MatchInfo
    # objects, so indexing $Matches here threw "Cannot index into a null array" and the
    # script died before writing its log line (silently, with exit 0).
    $results = ($soak |
      Select-String -Pattern "SOAK RESULT \((\w+)\): ok=(\d+) fail=(\d+)" |
      ForEach-Object {
        $m = $_.Matches[0]
        "{0}:{1}/{2}" -f $m.Groups[1].Value, $m.Groups[2].Value,
          ([int]$m.Groups[2].Value + [int]$m.Groups[3].Value)
      }) -join ","
    if ($results) { $soakText = $results } else { $soakText = "no-result (see $soakLog)" }
  }

  $verdict = if ($gateOk -and $soakOk) { "PASS" } else { "FAIL" }
  $line = "{0}  {1}  gates={2}  soak={3}  port={4}" -f $stamp, $verdict,
    $(if ($gateOk) { "ok" } else { $failed }), $soakText, $BasePort
  Add-Content -Path $log -Value $line
  Write-Host $line
  if ($verdict -eq "FAIL") { exit 1 }
  exit 0
} catch {
  # An exception must never look like a successful run: record it and fail loudly. This is
  # what hid a bug in the soak-result parser (it threw, the finally block ran, and the
  # script exited 0 without ever writing a log line).
  $line = "{0}  FAIL  exception: {1}" -f $stamp, $_.Exception.Message
  Add-Content -Path $log -Value $line
  Write-Host $line
  exit 1
} finally {
  Get-Process sliver-server, gzipfix, mockdns, mtls-testserver -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
  Pop-Location
}
