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
  # DNS soak: how many times to run dns-stub-selftest back to back. The flake that showed up once
  # in v0.23 has never reproduced (30 consecutive clean runs), so this belongs in the nightly
  # rather than in the gate: repetition is cheap here and it keeps the gate short.
  [int]$SoakRepeat = 0,
  # v0.28 W4a: minutes to keep one implant session busy after the gate (0 = skip). The gate stays
  # short on purpose; a leak needs hundreds of ticks, which only a nightly can afford.
  [int]$ImplantSoakMinutes = 30,
  [int]$BasePort = 0,
  # The full matrix costs 15-20 minutes; a quick nightly (or a host without WSL) can skip it.
  [switch]$SkipMatrix,
  # The HTTP end-to-end test compiles two implants; skip it on hosts without a C toolchain.
  [switch]$SkipHttpE2E,
  # The full server process test starts a real sliver-server; skip it where that is not possible (no binary, no
  # writable root, no network stack for the multiplayer listener).
  [switch]$SkipFullServerE2E
)
$ErrorActionPreference = "Continue"
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$log = Join-Path $repo "build\nightly.log"

# Single-instance guard. The future 03:00 task must never overlap with an interactive run:
# two nightlies share ports and servers, and the loser writes a FAIL that looks like a
# product defect (that is exactly what happened on the first scheduled attempt). The lock
# records the owning PID; a lock whose process is gone, or that is older than 30 minutes, is
# taken over. It is deliberately never deleted - staleness covers a crashed run, and this
# keeps the guard out of every exit path.
$lock = Join-Path $repo "build\nightly.lock"
if (Test-Path $lock) {
  $ownerText = (Get-Content $lock -ErrorAction SilentlyContinue | Select-Object -First 1)
  $lockAge = (Get-Date) - (Get-Item $lock).LastWriteTime
  $ownerAlive = $false
  if ($ownerText -match '^\d+$') {
    $ownerAlive = $null -ne (Get-Process -Id ([int]$ownerText) -ErrorAction SilentlyContinue)
  }
  if ($ownerAlive -and $lockAge.TotalMinutes -lt 30) {
    Write-Host "nightly: another run is in progress (pid $ownerText), refusing to start"
    exit 2
  }
  Write-Host "nightly: taking over a stale lock (pid '$ownerText', age $([int]$lockAge.TotalMinutes)m)"
}
$lockDir = Split-Path -Parent $lock
if (-not (Test-Path $lockDir)) { New-Item -ItemType Directory -Force -Path $lockDir | Out-Null }
Set-Content -Path $lock -Value $PID -Encoding ASCII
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

  if ($SoakRepeat -gt 0) {
    $dnsLog = Join-Path (Split-Path -Parent $log) "nightly-dns-soak.log"
    Remove-Item -Force $dnsLog -ErrorAction SilentlyContinue
    # --- implant soak (v0.28 W4a) -------------------------------------------------------------
  $implantSoakText = "skipped"
  $implantSoakOk = $true
  if ($ImplantSoakMinutes -gt 0) {
    $soakLog = Join-Path (Split-Path -Parent $log) "nightly-implant-soak.log"
    Remove-Item -Force $soakLog -ErrorAction SilentlyContinue
    $soakArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                  ".\tests\scripts\inject-config-selftest.ps1",
                  "-Port", ($BasePort + 300), "-SoakMinutes", "$ImplantSoakMinutes",
                  "-SoakInterval", "30", "-SoakWarmupSeconds", "60",
                  "-ReconnectRounds", "$ImplantReconnectRounds")
    $soakProc = Start-Process -FilePath "powershell" -ArgumentList $soakArgs -NoNewWindow -Wait -PassThru `
      -RedirectStandardOutput $soakLog -RedirectStandardError "$soakLog.err"
    $verdictLine = (Get-Content $soakLog -ErrorAction SilentlyContinue |
      Select-String -Pattern "soak samples:|SOAK ok|SOAK LEAK" | Select-Object -Last 2 |
      ForEach-Object { $_.Line.Trim() }) -join " | "
    $implantSoakOk = ($soakProc.ExitCode -eq 0)
    $implantSoakText = if ($verdictLine) { $verdictLine } else { "no verdict (see $soakLog)" }
    if (-not $implantSoakOk) { $failed = "$failed; implant soak FAILED" }
  }

  $dnsFails = 0
    for ($i = 1; $i -le $SoakRepeat; $i++) {
      Get-Process sliver-server, gzipfix, mockdns -ErrorAction SilentlyContinue |
        Stop-Process -Force -ErrorAction SilentlyContinue
      Start-Sleep -Seconds 1
      $dnsArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                   ".\tests\scripts\dns-stub-selftest.ps1", "-Port", ($BasePort + 200 + $i))
      $dnsProc = Start-Process -FilePath "powershell" -ArgumentList $dnsArgs -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput (Join-Path $env:TEMP "dns-soak-$i.log") `
        -RedirectStandardError (Join-Path $env:TEMP "dns-soak-$i.err")
      $state = if ($dnsProc.ExitCode -eq 0) { "ok" } else { "FAIL" }
      Add-Content -Path $dnsLog -Value ("dns soak {0}/{1}: {2} (exit {3})" -f $i, $SoakRepeat, $state, $dnsProc.ExitCode)
      if ($dnsProc.ExitCode -ne 0) { $dnsFails++ }
    }
    $dnsText = if ($dnsFails -eq 0) { "dns soak $SoakRepeat/$SoakRepeat ok" } else { "dns soak $dnsFails/$SoakRepeat FAILED" }
    if ($dnsFails -gt 0) { $failed = "$failed; $dnsText" }
  } else {
    $dnsText = "dns soak skipped (use -SoakRepeat N)"
  }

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

  # HTTP(S) C2 end to end: build an implant through the RPC's own code path and make it answer a real RPC over
  # plaintext and TLS. This is the only test that exercises the C implant's HTTP session layer against the real
  # server; it costs two implant builds (~50s each).
  $httpE2EOk = $true
  $httpE2EText = "skipped"
  if (-not $SkipHttpE2E) {
    $httpLog = Join-Path (Split-Path -Parent $log) "nightly-http-e2e.log"
    Remove-Item -Force $httpLog -ErrorAction SilentlyContinue
    Push-Location (Split-Path -Parent $repo)
    $env:SLIVER_CPP_HTTP_E2E = "1"
    $env:GOPROXY = "off"
    & go test -vet=off -count=1 -timeout 30m -tags "go_sqlite,server" ./server/c2e2e/ `
      -run "TestHTTPC2PingRoundTrip" *> $httpLog
    $httpE2EOk = ($LASTEXITCODE -eq 0)
    Pop-Location
    $summaryLine = (Get-Content $httpLog -ErrorAction SilentlyContinue |
      Select-String -Pattern "^(ok|FAIL)\s" | Select-Object -Last 1)
    if ($summaryLine) {
      $httpE2EText = $summaryLine.Line.Trim()
    } else {
      $httpE2EText = "no-summary (see $httpLog)"
    }
  }

  # Full server process: the operator's path end to end - a real sliver-server binary, an operator config minted by
  # its own CLI, generate-cpp and StartHTTPListener over mTLS RPC, the implant registering, and a Ping answering
  # through the process. This is the only test that crosses the process boundary; it caught a deployment-level bug
  # where the implant output directory ignored a relocated SLIVER_ROOT_DIR.
  #
  # SLIVER_SERVER_BIN shortens it by reusing a built binary; otherwise the test compiles one.
  $fullServerOk = $true
  $fullServerText = "skipped"
  if (-not $SkipFullServerE2E) {
    $fullLog = Join-Path (Split-Path -Parent $log) "nightly-full-server.log"
    Remove-Item -Force $fullLog -ErrorAction SilentlyContinue
    # The test seeds an HTTP C2 profile into the database from its own process and the server reads the same
    # database, so both must agree on the root - and it has to be writable.
    $savedRoot = $env:SLIVER_ROOT_DIR
    $savedE2ERoot = $env:SLIVER_E2E_ROOT
    $e2eRoot = Join-Path (Split-Path -Parent $log) "full-e2e-root"
    Remove-Item -Recurse -Force $e2eRoot -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $e2eRoot | Out-Null
    $env:SLIVER_ROOT_DIR = $e2eRoot
    $env:SLIVER_E2E_ROOT = $e2eRoot
    $env:SLIVER_FULL_SERVER_E2E = "1"
    $env:GOPROXY = "off"
    Push-Location (Split-Path -Parent $repo)
    & go test -vet=off -count=1 -timeout 45m -tags "go_sqlite,server" ./server/c2e2e/ `
      -run "TestFullServerProcessHTTPImplant" *> $fullLog
    $fullServerOk = ($LASTEXITCODE -eq 0)
    Pop-Location
    $env:SLIVER_ROOT_DIR = $savedRoot
    $env:SLIVER_E2E_ROOT = $savedE2ERoot
    $summaryLine = (Get-Content $fullLog -ErrorAction SilentlyContinue |
      Select-String -Pattern "^(ok|FAIL)\s" | Select-Object -Last 1)
    if ($summaryLine) {
      $fullServerText = $summaryLine.Line.Trim()
    } else {
      $fullServerText = "no-summary (see $fullLog)"
    }
  }

  # Full channel matrix. Not in the gate (it costs 15-20 minutes), and the reason a nightly exists: shape *and*
  # bytes are recorded per channel, so a toolchain that starts producing something different shows up the next
  # morning instead of at release time. A CHANGED verdict is a signal, not a failure.
  $matrixOk = $true
  $matrixText = "skipped"
  if (-not $SkipMatrix) {
    $matrixLog = Join-Path (Split-Path -Parent $log) "nightly-matrix.log"
    Remove-Item -Force $matrixLog -ErrorAction SilentlyContinue
    $matrixArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ".\tests\scripts\verify-build-matrix.ps1",
      "-Profile", "full", "-ReportDir", (Join-Path (Split-Path -Parent $log) "nightly"))
    $matrixProc = Start-Process -FilePath "powershell" -ArgumentList $matrixArgs -NoNewWindow -Wait -PassThru `
      -RedirectStandardOutput $matrixLog -RedirectStandardError "$matrixLog.err"
    $matrixOk = ($matrixProc.ExitCode -eq 0)
    $matrixSummary = (Get-Content $matrixLog -ErrorAction SilentlyContinue |
      Select-String -Pattern "summary: (.*)$" | Select-Object -Last 1)
    if ($matrixSummary) {
      $matrixText = $matrixSummary.Matches[0].Groups[1].Value.Trim()
    } else {
      $matrixText = "no-summary (see $matrixLog)"
    }
  }

  $verdict = if ($gateOk -and $matrixOk -and $httpE2EOk -and $fullServerOk -and $soakOk -and ($dnsFails -eq 0) -and $implantSoakOk) { "PASS" } else { "FAIL" }
  $line = "{0}  {1}  gates={2}  matrix=[{3}]  http={4}  fullserver={5}  soak={6}  dns={7}  implant={8}  port={9}" -f
    $stamp, $verdict, $(if ($gateOk) { "ok" } else { $failed }), $matrixText, $httpE2EText, $fullServerText,
    $soakText, $dnsText, $implantSoakText, $BasePort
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
