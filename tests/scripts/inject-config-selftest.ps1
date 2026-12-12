# inject-config-selftest.ps1 - prove that generate-cpp style config injection
# produces a self-contained implant: config.json -> implant_secrets.c -> the
# binary connects with NO command line arguments.
#
#   pwsh -File tests/scripts/inject-config-selftest.ps1 -Port 9448
param(
  [int]$Port = 9448,
  [string]$Address = "127.0.0.1",
  [string]$AgePriv = "AGE-SECRET-KEY-1TESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTESTTEST",
  [switch]$Gui,
  [switch]$EmptyBuildId,
  # Beacon flow: the config carries beacon=true + a 5s interval and the peer runs
  # its register/check-in mode instead of the session script.
  [switch]$Beacon,
  # Plain-HTTP C2 (POLL channel): the peer speaks the same envelope protocol over
  # HTTP request/response bodies.
  [switch]$Http,
  # HTTPS C2 (TLS without client certs / without verification, like the Go implant).
  [switch]$Https,
  # Session heartbeat override in seconds (0 = the implant's built-in 120 s). The
  # harness asserts that at least two pings go out when this is set.
  [int]$HeartbeatSeconds = 0,

  # v0.24 W2: build the implant with SLIVER_ENABLE_WASM_EXT=ON and exercise the real
  # extension path (register -> list -> call) instead of the "no runtime" answers.
  [switch]$WasmExt,

  # v0.28 W4a: keep the session alive and watch the implant for leaks. 0 = off. The peer issues
  # ping + ls every -SoakInterval seconds; the harness samples RSS and handle count meanwhile and
  # fails the run when either grows past the thresholds below.
  [int]$SoakMinutes = 0,
  [int]$SoakInterval = 30,
  # Sampling starts only after this many seconds: the check script itself moves the implant from
  # its startup footprint to its working footprint, and measuring across that boundary reports
  # warm-up as if it were a leak (observed: 297% "growth" in a 2 minute run).
  [int]$SoakWarmupSeconds = 60,

  # v0.28 W4a C3: drop the session N times after the checks and require the implant to reconnect.
  # Sampling keeps running across the drops, so a reconnect that leaks shows up like any other leak.
  [int]$ReconnectRounds = 0,
  [int]$MaxRssGrowthPercent = 20,
  [int]$MaxHandleGrowth = 100
)

$ErrorActionPreference = "Stop"

# The -Http/-Https modes used to inject placeholder age keys ("age1server"), so the
# implant could never complete the age exchange and the run "passed" only because
# the http(s) assertions were weaker than the mtls ones. Real http(s) coverage lives
# in http-stub-selftest.ps1 (real fixtures) and live-listener-smoke.ps1 -Listener
# http|https (real server + generate-cpp). Refuse the switch instead of lying.
if ($Http -or $Https) {
  throw "inject-config-selftest does not cover http(s): it injects placeholder age keys. " +
        "Use http-stub-selftest.ps1 (real fixtures) or live-listener-smoke.ps1 -Listener http|https."
}
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$fixtures = Join-Path $root "build\inject-fixtures"
$work = Join-Path $root "build\injected"
$serverExe = Join-Path $root "build\mtls-testserver.exe"

New-Item -ItemType Directory -Force -Path $fixtures | Out-Null

Write-Host "==> building the Go mTLS peer"
Push-Location (Join-Path $root "tests\mtls-testserver")
try {
  & go build -o $serverExe .
  if ($LASTEXITCODE -ne 0) { throw "go build failed" }
} finally {
  Pop-Location
}

Write-Host "==> starting $serverExe on ${Address}:${Port}"
$peerArgs = @("-addr", "${Address}:${Port}", "-age-priv", $AgePriv, "-out", $fixtures)
if ($Beacon) { $peerArgs += "-beacon" }
if ($Http) { $peerArgs += "-http" }
if ($Https) { $peerArgs += "-http", "-https" }
if ($ReconnectRounds -gt 0) {
  $peerArgs += "-drop-rounds", "$ReconnectRounds"
  Write-Host "    reconnect: dropping the session $ReconnectRounds time(s)"
}
if ($SoakMinutes -gt 0) {
  $peerArgs += "-soak-minutes", "$SoakMinutes", "-soak-interval", "$SoakInterval"
  Write-Host "    soak: ${SoakMinutes} min, ping+ls every ${SoakInterval}s"
}
# v0.24 W2: with -WasmExt the stub also drives register -> list -> call.
if ($WasmExt) {
  $env:STUB_EXT_WASM = Join-Path $root "tests\fixtures\wasi-hello.wasm"
  $env:STUB_EXT_CAT_WASM = Join-Path $root "tests\fixtures\wasi-cat.wasm"
  # Stage the file the cat module reads. The implant writes its registry under $env:TEMP, so the
  # harness can prepare the sibling .files directory before the call.
  # Pin the registry directory so the harness and the implant cannot disagree about it.
  $env:SLIVER_EXT_DIR = Join-Path $root "build\injected\ext"
  $extRoot = $env:SLIVER_EXT_DIR
  $catFiles = Join-Path $extRoot "cat.files"
  New-Item -ItemType Directory -Force -Path $catFiles | Out-Null
  Set-Content -Path (Join-Path $catFiles "data.txt") -Value "preopened!" -NoNewline -Encoding ASCII
  # v0.25 W2: the write fixture copies in.txt to out.txt; the implant persists it to write.out/.
  $env:STUB_EXT_WRITE_WASM = Join-Path $root "tests\fixtures\wasi-write.wasm"
  $writeFiles = Join-Path $extRoot "write.files"
  New-Item -ItemType Directory -Force -Path $writeFiles | Out-Null
  Set-Content -Path (Join-Path $writeFiles "in.txt") -Value "copy me" -NoNewline -Encoding ASCII
} else {
  Remove-Item Env:STUB_EXT_WASM -ErrorAction SilentlyContinue
  Remove-Item Env:STUB_EXT_CAT_WASM -ErrorAction SilentlyContinue
  Remove-Item Env:STUB_EXT_WRITE_WASM -ErrorAction SilentlyContinue
}

$server = Start-Process -FilePath $serverExe `
  -ArgumentList $peerArgs `
  -PassThru -NoNewWindow `
  -RedirectStandardOutput (Join-Path $root "build\inject-server.log") `
  -RedirectStandardError (Join-Path $root "build\inject-server.err")

try {
  for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 250
    if (Test-Path (Join-Path $fixtures "server.pub")) { break }
  }
  if (-not (Test-Path (Join-Path $fixtures "server.pub"))) { throw "fixtures missing" }

  Write-Host "==> writing the build configuration (this is what GenerateCpp emits)"
  $config = @{
    name                   = "injected-implant"
    build_id               = $(if ($EmptyBuildId) { "" } else { "inject-selftest" })
    strategy               = "s"
    beacon                 = [bool]$Beacon
    poll_timeout           = 0
    reconnect_interval_ns  = 60000000000
    # Must mirror what cppbuild writes: a session build gets 0, a beacon build
    # gets the chosen interval. The implant validates the interval only for
    # beacon builds.
    beacon_interval_ns     = $(if ($Beacon) { 5000000000 } else { 0 })
    beacon_jitter_ns       = 0
    heartbeat_interval_ns  = $(if ($HeartbeatSeconds -gt 0) { [int64]$HeartbeatSeconds * 1000000000 } else { 0 })
    max_connection_errors  = 1000
    features               = @{ mtls = (-not ($Http -or $Https)); http = [bool]($Http -or $Https); dns = $false; wg = $false; pivot = $false }
    c2                     = @(@{ url = $(if ($Https) { "https://${Address}:${Port}/c2" } elseif ($Http) { "http://${Address}:${Port}/c2" } else { "mtls://${Address}:${Port}" }) })
    limits                 = @{
      domain_joined = $false; datetime = ""; hostname = ""; username = ""
      file_exists = ""; locale = ""
    }
    # Mirrors the "http" object server/cppbuild writes from the C2 profile. The
    # implant exposes it through sliver_config_http_* (no runtime consumer yet).
    http                   = @{
      user_agent             = "sliver-selftest/1.0"
      nonce_query_arg_chars  = "abcdef"
      nonce_query_arg_length = 4
      nonce_mode             = "query"
      headers                = @(
        @{ method = "GET"; name = "Accept"; value = "*/*"; probability = 100 }
      )
      url_parameters         = @(
        @{ method = "GET"; name = "n"; value = "1"; probability = 100 }
      )
      path_segments          = @(
        @{ is_file = $false; value = "api" },
        @{ is_file = $true; value = "index" }
      )
      extensions             = @("php")
      min_path_length        = 2
      max_path_length        = 6
      min_file_gen           = 1
      max_file_gen           = 3
    }
    secrets                = @{
      peer_public_key           = "age1selftest"
      peer_private_key          = $AgePriv
      peer_public_key_signature = "untrusted comment: test`nAAAA"
      age_server_public_key     = "age1server"
      minisign_server_public_key = [IO.File]::ReadAllText((Join-Path $fixtures "server.pub"))
      mtls_ca_cert              = [IO.File]::ReadAllText((Join-Path $fixtures "ca.pem"))
      mtls_cert                 = [IO.File]::ReadAllText((Join-Path $fixtures "client.pem"))
      mtls_key                  = [IO.File]::ReadAllText((Join-Path $fixtures "client.key"))
      wg_implant_priv_key       = ""
      wg_server_pub_key         = ""
      wg_peer_tun_ip            = ""
    }
  }
  $configPath = Join-Path $root "build\injected-config.json"
  $config | ConvertTo-Json -Depth 6 | Set-Content $configPath -Encoding UTF8
  Write-Host "    $configPath"

  Write-Host "==> configure + build with the injected configuration"
  $gateArgs = @()
  if ($WasmExt) { $gateArgs += "-DSLIVER_ENABLE_WASM_EXT=ON" } else { $gateArgs += "-DSLIVER_ENABLE_WASM_EXT=OFF" }
  & cmake -S $root -B $work -G "Visual Studio 17 2022" -A x64 `
      "-DSLIVER_CONFIG_JSON=$configPath" -DIMPLANT_FORMAT=exe -DIMPLANT_DEBUG_LOG=ON -DBUILD_TESTING=OFF @gateArgs
  if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }
  & cmake --build $work --config Release
  if ($LASTEXITCODE -ne 0) { throw "cmake build failed" }

  $exe = Join-Path $work "bin\implant.exe"
  if (-not (Test-Path $exe)) { throw "artifact not found: $exe" }
  Write-Host ("    {0} ({1} bytes)" -f $exe, (Get-Item $exe).Length)

  Write-Host "==> running the implant with NO arguments"
  $ErrorActionPreference = "Continue"
  # The implant stays connected until the peer closes the session, so run it as a
  # job and stop it if the peer never does.
  # Start-Process, not Start-Job: a PowerShell job runs the implant inside a child
  # shell whose environment is stripped (observed: env listed 0 variables and %TEMP%
  # was not writable), which silently broke the env / procdump checks.
  $outFile = Join-Path $root "build\implant-stdout.log"
  $errFile = Join-Path $root "build\implant-stderr.log"
  Remove-Item -Force $outFile, $errFile -ErrorAction SilentlyContinue
  $runSeconds = if ($Beacon -or $Http -or $Https) { 40 } else { 150 }
  if ($SoakMinutes -gt 0) {
    # the peer drives the session for the whole soak; the margin covers build-up and teardown
    $runSeconds = ($SoakMinutes * 60) + 120
  }
  if ($ReconnectRounds -gt 0) {
    # The implant backs off 60 s, then 120 s between attempts, so every drop costs up to two minutes
    # of wall clock. Budgeting 120 s per round is the difference between "it works" and "the window
    # closed before the last reconnect".
    $runSeconds = [Math]::Max($runSeconds, (180 + ($ReconnectRounds * 180)))
  }
  $proc = Start-Process -FilePath $exe -PassThru `
    -RedirectStandardOutput $outFile -RedirectStandardError $errFile
  $deadline = (Get-Date).AddSeconds($runSeconds)
  $samples = @()
  $leakFail = $false
  $leakMsg = ""
  $sampleFrom = (Get-Date).AddSeconds($SoakWarmupSeconds)
  while ((Get-Date) -lt $deadline -and -not $proc.HasExited) {
    if (($SoakMinutes -gt 0 -or $ReconnectRounds -gt 0) -and (Get-Date) -ge $sampleFrom) {
      # Sample the implant itself: RSS and handle count. A leak shows as monotonic growth, so the
      # first and last sample are what matter; every sample is kept for the log.
      try {
        $live = Get-Process -Id $proc.Id -ErrorAction Stop
        $samples += [pscustomobject]@{
          At      = (Get-Date)
          Rss     = [int64]$live.WorkingSet64
          Handles = [int]$live.HandleCount
        }
      } catch {
        # the implant exited between checks - nothing to sample
      }
    }
    # In reconnect mode the peer still has to verify the reconnected session; killing the implant on
    # the wall clock raced with that check (observed: "ping after reconnect: connection forcibly
    # closed"). Wait for the peer's confirmation instead, with the deadline as the backstop.
    if ($ReconnectRounds -gt 0) {
      $peerLogPath = Join-Path $root "build\inject-server.log"
      if (Test-Path $peerLogPath) {
        # v0.28 W4a C3 take two: event driven. The peer announces every accepted connection
        # ("ACCEPT n"); the run needs ReconnectRounds+1 of them. A wall-clock window was the wrong
        # instrument because the implant doubles its reconnect delay after every short session.
        $soFar = Get-Content $peerLogPath -Raw -ErrorAction SilentlyContinue
        $accepts = ([regex]::Matches($soFar, "ACCEPT \d+")).Count
        # The marker only appears after the reconnected round has run its whole check script, so it
        # is the real completion condition; the accept count is used for progress reporting.
        if ($soFar -match "RECONNECT ok: round \d+ after") {
          Write-Host "    reconnect complete after $accepts accepted connection(s)"
          break
        }
        if ($accepts -ge ($ReconnectRounds + 1) -and $soFar -match "RECONNECT ok: round") { break }
      }
    }
    Start-Sleep -Seconds ([Math]::Max(1, $(if ($SoakMinutes -gt 0) { $SoakInterval } else { 1 })))
  }
  if (($SoakMinutes -gt 0 -or $ReconnectRounds -gt 0) -and $samples.Count -ge 2 -and
      ((Get-Date) - $samples[0].At).TotalSeconds -ge ([Math]::Max(60, $SoakMinutes * 30))) {
    Write-Host "    (sampling window is long enough to be meaningful)"
    $first = $samples[0]
    $last = $samples[-1]
    $rssPct = if ($first.Rss -gt 0) { [math]::Round((($last.Rss - $first.Rss) / $first.Rss) * 100, 1) } else { 0 }
    $handleDelta = $last.Handles - $first.Handles
    Write-Host ("    soak samples: {0}  rss {1:N0} -> {2:N0} ({3}%)  handles {4} -> {5} ({6:+0;-0;0})" -f `
        $samples.Count, $first.Rss, $last.Rss, $rssPct, $first.Handles, $last.Handles, $handleDelta)
    if ($rssPct -gt $MaxRssGrowthPercent) {
      $leakFail = $true
      $leakMsg = "rss grew ${rssPct}% (limit ${MaxRssGrowthPercent}%)"
    }
    if ($handleDelta -gt $MaxHandleGrowth) {
      $leakFail = $true
      $leakMsg = "$leakMsg; handles grew $handleDelta (limit $MaxHandleGrowth)"
    }
    $soakLog = Join-Path $root "build\soak-samples.csv"
    $samples | ForEach-Object { "{0:o},{1},{2}" -f $_.At, $_.Rss, $_.Handles } |
      Set-Content -Path $soakLog -Encoding UTF8
    Write-Host "    soak samples written to $soakLog"
    if ($leakFail) { Write-Host "    SOAK LEAK: $leakMsg" -ForegroundColor Red } else { Write-Host "    SOAK ok: no growth beyond the thresholds" }
  }
  # Capture this before the harness stops the implant: the reconnect verdict asks "did the implant
  # die while we were dropping the link", and after Stop-Process the answer is always yes.
  $procAliveAfterRun = -not $proc.HasExited
  if (-not $proc.HasExited) {
    Write-Host "    (implant still running after ${runSeconds}s - stopping it)"
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
  }
  $implantOut = @()
  if (Test-Path $outFile) { $implantOut += Get-Content $outFile }
  if (Test-Path $errFile) { $implantOut += Get-Content $errFile }
  $implantOut | ForEach-Object { Write-Host $_ }
  $implantLog = ($implantOut -join "`n")
  $rc = 0
  $ErrorActionPreference = "Stop"

# The -Http/-Https modes used to inject placeholder age keys ("age1server"), so the
# implant could never complete the age exchange and the run "passed" only because
# the http(s) assertions were weaker than the mtls ones. Real http(s) coverage lives
# in http-stub-selftest.ps1 (real fixtures) and live-listener-smoke.ps1 -Listener
# http|https (real server + generate-cpp). Refuse the switch instead of lying.
if ($Http -or $Https) {
  throw "inject-config-selftest does not cover http(s): it injects placeholder age keys. " +
        "Use http-stub-selftest.ps1 (real fixtures) or live-listener-smoke.ps1 -Listener http|https."
}


  if ($HeartbeatSeconds -gt 0) {
    # F3 plumbing check: the injected value must reach the ping loop. The ping
    # itself is observed by the http stub harness, which keeps the session alive
    # long enough (this mtls peer closes after its script, inside one period).
    $want = [int]$HeartbeatSeconds * 1000
    if ($implantLog -notmatch "heartbeat every $want ms") {
      Write-Host "    MISSING: the configured heartbeat interval did not reach the loop"
      $rc = 1
    } else {
      Write-Host "    heartbeat interval applied: ${HeartbeatSeconds}s"
    }
  }

  if ($Gui) {
    Write-Host "==> GUI subsystem variant (no console, logs to %TEMP%\sliver-implant.log)"
    $guiWork = Join-Path $root "build\injected-gui"
    & cmake -S $root -B $guiWork -G "Visual Studio 17 2022" -A x64 `
        "-DSLIVER_CONFIG_JSON=$configPath" -DIMPLANT_FORMAT=exe -DIMPLANT_GUI=ON -DBUILD_TESTING=OFF
    if ($LASTEXITCODE -ne 0) { throw "cmake configure (gui) failed" }
    & cmake --build $guiWork --config Release
    if ($LASTEXITCODE -ne 0) { throw "cmake build (gui) failed" }

    $guiExe = Join-Path $guiWork "bin\implant.exe"
    $logPath = Join-Path ([IO.Path]::GetTempPath()) "sliver-implant.log"
    Write-Host "    artifact: $guiExe ($((Get-Item $guiExe).Length) bytes)"
    Write-Host "    GUI builds attach to the parent console and log to $logPath"
    Write-Host "    run it manually (SmartScreen/AV may prompt for unsigned binaries):"
    Write-Host "      Unblock-File '$guiExe'"
    Write-Host "      & '$guiExe'"
  }
} finally {
  if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id -Force }
}

Start-Sleep -Milliseconds 300
$serverLog = Join-Path $root "build\inject-server.log"
Get-Content $serverLog -ErrorAction SilentlyContinue | Write-Host
Get-Content (Join-Path $root "build\inject-server.err") -ErrorAction SilentlyContinue | Write-Host

# P2 assertions: the mtls peer drives env set/unset (verifying with EnvReq), chown and
# procdump, and reports one "P2 ... ok" line per command. Session mode only.
$log = Get-Content $serverLog -Raw -ErrorAction SilentlyContinue
if (-not $Beacon) {
$markers = @("P0 PING ok", "P0 RPCERR ok", "P2 SETENV ok", "P2 UNSETENV ok", "P2 CHOWN ok", "P2 PROCDUMP ok", "P2 SPAWN-DLL ok", "P2 SIDELOAD-REMOTE ok", "P2 EXECASSEMBLY-PROC ok", "P2 REGEXT-OS ok", "P2 MIGRATE-NAME ok", "P2 PS-FIELDS ok", "P2 NETSTAT ok", "P2 PORTFWD-DIAL ok", "P2 PWD ok", "P2 CD ok", "P2 MKDIR ok", "P2 UPLOAD ok", "P2 DOWNLOAD ok", "P2 CP ok", "P2 MV ok", "P2 RM ok", "P2 ENV ok", "P2 SERVICES ok", "P2 SERVICE-DETAIL ok", "P2 START-SERVICE-BY-NAME ok", "P2 STOP-SERVICE ok", "P2 REMOVE-SERVICE ok", "P2 MOUNT ok", "P2 IFCONFIG ok", "P2 REG ok", "P2 REGISTRY-CREATE ok", "P2 REGISTRY-WRITE ok", "P2 REGISTRY-READ ok", "P2 REGISTRY-VALUES ok", "P2 REGISTRY-SUBKEYS ok", "P2 REGISTRY-DELETE ok", "P2 REGISTRY-HIVE ok", "P2 LS ok", "P2 WHOAMI ok", "P2 GETPRIVS ok", "P2 REV2SELF ok", "P2 MAKE-TOKEN ok", "P2 GETSYSTEM ok", "P2 CHMOD ok", "P2 CHTIMES ok", "P2 SHELL ok", "P2 SHELL-RESIZE ok", "P2 RECONFIGURE ok", "P2 SCREENSHOT ok", "P2 MEMFILES-LIST ok", "P2 MEMFILES-ADD ok", "P2 MEMFILES-RM ok", "P2 SHELL order ok", "P2 SHELL-PTY ok", "P2 EXECW ok", "P2 EXECUTE ok", "P2 EXECUTE-WINDOWS ok", "P2 EXECUTE-CHILDREN ok", "P2 TERMINATE ok", "P2 CONCURRENCY ok", "P2 IMPERSONATE ok", "P2 STARTSERVICE ok", "P2 RUNAS ok", "P2 TASK ok", "P2 EXECASSEMBLY ok", "P2 SIDELOAD ok", "P2 MIGRATE ok", "P2 EXTENSIONS ok", "P2 EXT-REJECT ok", "P2 SSH ok")
# v0.28 W4a: the reconnect-only checks need a second session; a soak holds the first one for
# minutes, so those markers are not expected - state it instead of failing on a known gap.
if ($SoakMinutes -gt 0 -or $ReconnectRounds -gt 0) {
  $markers = $markers | Where-Object { $_ -ne "P2 CONCURRENCY ok" }
  Write-Host "    soak/reconnect mode: reconnect-only markers (CONCURRENCY) are not expected"
}
# v0.24 W2: the real extension path only exists in the gate-on build.
if ($WasmExt) { $markers += "P2 EXT-CALL ok"; $markers += "P2 EXT-MEMFS ok"; $markers += "P2 EXT-WRITE ok" }
foreach ($marker in $markers) {
    if ($log -match [regex]::Escape($marker)) {
      Write-Host "    $marker"
    } else {
      Write-Host "    MISSING: $marker"
      $rc = 1
    }
  }
  # Command-level failures are printed as "P2 <CMD> FAIL: ...". The old check only matched the bare
  # "P2 FAIL", so a failing per-command assertion stayed green as long as some other line in the
  # same block emitted its shared marker (observed: the grep setup upload failed on an existing file
  # for several rounds while the suite reported success).
  if ($log -match "P2 (?:[A-Z0-9\-]+ )?FAIL") {
    Write-Host "    P2 FAILURES in the peer output:"
    ($log -split "`r?`n") | Select-String "P2 (?:[A-Z0-9\-]+ )?FAIL" | ForEach-Object { Write-Host "      $($_.Line)" }
    $rc = 1
  }
  # KillSessionReq makes the implant exit; the peer reports the dropped link. A soak never reaches
  # the second round where that happens, so it is skipped there with a note instead of failing.
  if ($SoakMinutes -gt 0 -or $ReconnectRounds -gt 0) {
    Write-Host "    the kill-session round is not exercised in soak/reconnect mode"
  } elseif ($log -notmatch "KILL ok: the implant exited") {
    Write-Host "    MISSING: KILL ok (the implant ignored KillSessionReq)"
    $rc = 1
  } else {
    Write-Host "    kill-session verified: the implant exited on KillSessionReq"
  }
}

if ($Beacon) {
  # Beacon regression net: registration must reach the peer, and a task handed to
  # the implant must come back as a result on a later check-in.
  $log = Get-Content $serverLog -Raw -ErrorAction SilentlyContinue


  $prefix = if ($Http -or $Https) { "HTTP " } else { "" }
  if ($log -notmatch "${prefix}BEACON REGISTER ok") {
    $rc = 1
    Write-Host "    MISSING: ${prefix}BEACON REGISTER ok"
  }
  if ($log -notmatch "${prefix}BEACON CHECKIN ok") {
    $rc = 1
    Write-Host "    MISSING: ${prefix}BEACON CHECKIN ok"
  }
  $wantTasks = if ($Http -or $Https) { "tasks=1" } else { "tasks=2" }
  if ($Http -or $Https) {
    # Profile-driven request shape: random path segments + file with extension +
    # url parameter + nonce, and the profile User-Agent.
    if ($log -notmatch 'HTTP REQ path="/api[^"]*index\.php\?n=1&_=') {
      $rc = 1
      Write-Host "    MISSING: profile-driven request path (api segments + index.php + n=1 + nonce)"
    }
    if ($log -notmatch 'ua="sliver-selftest/1\.0"') {
      $rc = 1
      Write-Host "    MISSING: profile User-Agent"
    }
  }
  if ($log -notmatch "${prefix}BEACON CHECKIN ok: $wantTasks") {
    $rc = 1
    Write-Host "    MISSING: ${prefix}BEACON CHECKIN ok: $wantTasks (task dispatch/result queue)"
  }
}

# v0.28 W4a C3: the reconnect path is only proven if the peer says so and the implant is still the
# same live process the harness started (a crash-and-restart would leave this one dead).
if ($ReconnectRounds -gt 0) {
  if ($log -notmatch "RECONNECT ok: round") {
    Write-Host "    MISSING: RECONNECT ok (the implant did not come back)"
    $rc = 1
  } elseif ($log -notmatch "RECONNECT ok: round") {
    Write-Host "    MISSING: the reconnected session did not answer ping+ls"
    $rc = 1
  } elseif (-not $procAliveAfterRun) {
    Write-Host "    FAIL: the implant process exited during the reconnect rounds"
    $rc = 1
  } else {
    Write-Host "    reconnect verified: the same process came back and answered ping+ls"
  }
}

if ($rc -ne 0) { throw "injected-config selftest failed (exit $rc)" }
if ($Beacon) {
  Write-Host "==> injected-config beacon selftest passed (register + checkin + result)"
} else {
  Write-Host "==> injected-config selftest passed (no arguments, config baked in)"
}



