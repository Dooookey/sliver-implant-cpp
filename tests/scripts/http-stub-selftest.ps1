# http-stub-selftest.ps1 - offline regression for the HTTP C2 protocol.
#
# Starts tests/gzipfix's listener stub (real age exchange + CipherContext +
# cookie semantics), builds an implant whose HTTP config points at it, runs it and
# asserts the session handshake plus at least one authenticated POST.
#
#   pwsh -File tests/scripts/http-stub-selftest.ps1 -Port 9780
#   pwsh -File tests/scripts/http-stub-selftest.ps1 -Port 9780 -Encoder HEX
param(
  [int]$Port = 9780,
  [string]$Address = "127.0.0.1",
  # Codec for this run. AUTO lets the implant pick at run time (base64, because the
  # configuration below carries an id for it); every other name pins the codec
  # through -DSLIVER_HTTP_ENCODER so the stub and the implant must agree on it.
  [string]$Encoder = "AUTO",
  # Negative case: the stub answers polls with an unverifiable (all zero) signature
  # header, so the implant must refuse the body and never dispatch the task.
  [switch]$UnsignedBody,
  # Burst case: the stub hands out a shell request and feeds it a command that
  # produces ~200 KB, so the implant's reader thread emits many TunnelData frames.
  # This is what proves the batched flush (few writes, many frames).
  [switch]$ShellBurst,
  # Beacon case: the build carries beacon=true and the stub drives
  # BeaconRegister(93)/BeaconTasks(94): register -> task -> result on a later check-in.
  [switch]$Beacon,
  # Buffered-shell case: beacon mode, but the stub drives a shell whose output
  # (~1.7 MB, ~100 TunnelData frames) exceeds the 64 slot result queue, so the
  # reader has to park on the backpressure condition. Asserts contiguous
  # sequences and that the reader reached EOF (MsgTunnelClose) instead of dying
  # on a full queue.
  [switch]$BeaconShell,
  # Session heartbeat override in seconds (0 = built-in 120 s). With 5 s inside the
  # 15 s run below at least two real pings must go out.
  [int]$HeartbeatSeconds = 0,
  # Malformed response: the stub answers polls with a broken HTTP response and the implant
  # must report an error and stay alive (bad-chunked, bad-status, huge-header, short-body,
  # garbage). Before the v0.17 parsing fixes these either stalled for 30 s or vanished.
  [string]$Malformed = ""
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$build = Join-Path $root "build"
$work = Join-Path $build "stub-implant"
# Fresh build directory per run: a stale CMake cache or object file could keep an
# earlier encoder pin (the "incremental build links the old sliver_core.lib"
# pitfall in docs/refactor/25-handoff.md).
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue

# The ids below are the ones written into the test configuration's encoders{}
# block; STUB_ENC_MAP tells the stub which codec each id means (mirroring the
# listener's EncoderFromNonce lookup).
$encoders = @{ base64 = 101; base58 = 102; base32 = 103; hex = 104; english = 105; gzip = 106; png = 107 }
$encoderPlan = @{
  AUTO   = @{ map = "$($encoders.base64):base64"; expect = "base64"; pin = "AUTO" }
  NOP    = @{ map = "";                          expect = "nop";    pin = "NOP" }
  BASE64 = @{ map = "$($encoders.base64):base64"; expect = "base64"; pin = "BASE64" }
  HEX    = @{ map = "$($encoders.hex):hex";       expect = "hex";    pin = "HEX" }
  BASE32 = @{ map = "$($encoders.base32):base32"; expect = "base32"; pin = "BASE32" }
  GZIP   = @{ map = "$($encoders.gzip):gzip";     expect = "gzip";   pin = "GZIP" }
}
$encName = $Encoder.ToUpperInvariant()
if (-not $encoderPlan.ContainsKey($encName)) {
  throw "unknown -Encoder '$Encoder' (AUTO|NOP|BASE64|HEX|BASE32|GZIP)"
}
$plan = $encoderPlan[$encName]
Write-Host "==> encoder under test: $encName (expects the stub to use '$($plan.expect)')"

Write-Host "==> building the stub + fixture tool"
Push-Location (Join-Path $root "tests\gzipfix")
try {
  & go build -o (Join-Path $build "gzipfix.exe") .
  if ($LASTEXITCODE -ne 0) { throw "go build failed" }
  & (Join-Path $build "gzipfix.exe") keyex-gen | Out-Null
} finally {
  Pop-Location
}

$serverId = (Get-Content (Join-Path $build "keyex-server.id") -Raw).Trim()
$serverPub = (Get-Content (Join-Path $build "keyex-server.pub") -Raw).Trim()
$peerId = (Get-Content (Join-Path $build "keyex-peer.id") -Raw).Trim()
$peerPub = (Get-Content (Join-Path $build "keyex-peer.pub") -Raw).Trim()

Write-Host "==> starting the listener stub on ${Address}:${Port}"
$env:STUB_MALFORMED = "$Malformed"
$env:STUB_ADDR = "${Address}:${Port}"
$env:STUB_SERVER_ID = $serverId
$env:STUB_PEER_ID = $peerId
$env:STUB_COOKIE = "sid"
# Which codec each encoder id means, so the stub decodes exactly like the listener
# would (EncoderFromNonce -> registry lookup).
$env:STUB_ENC_MAP = $plan.map
# The listener signs every poll body with its minisign key; the stub derives the
# same kind of key from its age identity and writes the public half here so it can
# be injected into the build (minisign_server_public_key).
$signerPub = Join-Path $build "stub-signer.pub"
Remove-Item -Force $signerPub -ErrorAction SilentlyContinue
$env:STUB_SIGNER_PUB = $signerPub
$env:STUB_SIGN = $(if ($UnsignedBody) { "0" } else { "1" })
# Queue one Ls request: Envelope{ID=42, Type=5 (LsReq), Data={Path="."}} so the
# implant has to dispatch it and post the Ls response back. The burst case lets the
# stub drive a shell instead, so no Ls task is queued there.
if ($ShellBurst) {
  Remove-Item Env:STUB_TASK -ErrorAction SilentlyContinue
  $env:STUB_SHELL = "1"
  Remove-Item Env:STUB_BEACON_SHELL -ErrorAction SilentlyContinue
} elseif ($BeaconShell) {
  Remove-Item Env:STUB_TASK -ErrorAction SilentlyContinue
  Remove-Item Env:STUB_SHELL -ErrorAction SilentlyContinue
  $env:STUB_BEACON_SHELL = "1"
} elseif ($Beacon) {
  Remove-Item Env:STUB_TASK -ErrorAction SilentlyContinue
  Remove-Item Env:STUB_SHELL -ErrorAction SilentlyContinue
  Remove-Item Env:STUB_BEACON_SHELL -ErrorAction SilentlyContinue
} else {
  $env:STUB_TASK = "082a10051a030a012e"
  Remove-Item Env:STUB_SHELL -ErrorAction SilentlyContinue
  Remove-Item Env:STUB_BEACON_SHELL -ErrorAction SilentlyContinue
}
$stubLog = Join-Path $build "stub.log"
$stub = Start-Process -FilePath (Join-Path $build "gzipfix.exe") -ArgumentList "stub" `
  -PassThru -NoNewWindow -RedirectStandardOutput $stubLog `
  -RedirectStandardError (Join-Path $build "stub.err")

try {
  Start-Sleep -Seconds 2
  if (-not (Test-Path $signerPub)) { throw "the stub did not write its minisign public key" }
  $serverMinisignPub = (Get-Content $signerPub -Raw).Trim()

  Write-Host "==> writing the build configuration"
  $config = @{
    name                  = "stub-implant"
    build_id              = "stub-selftest"
    strategy              = "s"
    beacon                = [bool]($Beacon -or $BeaconShell)
    poll_timeout          = 0
    reconnect_interval_ns = 60000000000
    # A beacon build validates its interval, so a beacon case needs a real one. 2 s
    # keeps a 25 s window worth several check-ins.
    beacon_interval_ns    = $(if ($Beacon -or $BeaconShell) { 2000000000 } else { 0 })
    beacon_jitter_ns      = 0
    heartbeat_interval_ns = $(if ($HeartbeatSeconds -gt 0) { [int64]$HeartbeatSeconds * 1000000000 } else { 0 })
    max_connection_errors = 1000
    features              = @{ mtls = $false; http = $true; dns = $false; wg = $false; pivot = $false }
    c2                    = @(@{ url = "http://${Address}:${Port}/" })
    limits                = @{
      domain_joined = $false; datetime = ""; hostname = ""; username = ""
      file_exists = ""; locale = ""
    }
    encoders              = @{ base64 = 101; base58 = 102; base32 = 103; hex = 104; english = 105; gzip = 106; png = 107 }
    secrets               = @{
      peer_public_key          = $peerPub
      peer_private_key         = $peerId
      peer_public_key_signature = ""
      age_server_public_key    = $serverPub
      minisign_server_public_key = $serverMinisignPub
      mtls_ca_cert             = ""
      mtls_cert                = ""
      mtls_key                 = ""
      wg_implant_priv_key      = ""
      wg_server_pub_key        = ""
      wg_peer_tun_ip           = ""
    }
  }
  $configPath = Join-Path $work "config.json"
  New-Item -ItemType Directory -Force -Path $work | Out-Null
  $json = $config | ConvertTo-Json -Depth 12
  [IO.File]::WriteAllText($configPath, $json, (New-Object Text.UTF8Encoding($false)))

  Write-Host "==> configure + build"
  & cmake -S $root -B $work -G "Visual Studio 17 2022" -A x64 `
      "-DSLIVER_CONFIG_JSON=$configPath" "-DSLIVER_HTTP_ENCODER=$($plan.pin)" `
      -DIMPLANT_FORMAT=exe -DIMPLANT_DEBUG_LOG=ON -DBUILD_TESTING=OFF
  if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }
  & cmake --build $work --config Release
  if ($LASTEXITCODE -ne 0) { throw "cmake build failed" }

  $exe = Join-Path $work "bin\implant.exe"
  Write-Host "==> running the implant against the stub"
  $job = Start-Job -ScriptBlock { param($p) & $p 2>&1 } -ArgumentList $exe
  $runSeconds = if ($BeaconShell) { 90 } elseif ($ShellBurst) { 45 } elseif ($Beacon) { 30 } else { 15 }
  Start-Sleep -Seconds $runSeconds
  $out = Receive-Job -Job $job -ErrorAction SilentlyContinue
  Stop-Job -Job $job -ErrorAction SilentlyContinue
  Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
  $out | ForEach-Object { Write-Host $_ }
  # -match on an array filters it, so collapse the log first.
  $implantLog = ($out | Out-String)

  if ($HeartbeatSeconds -gt 0) {
    # The stub keeps the session alive for the whole run, so a configured cadence
    # shows up as real pings (unlike the mtls peer, which closes early).
    $pings = ([regex]::Matches($implantLog, "heartbeat ping sent")).Count
    Write-Host "    heartbeat pings observed: $pings (interval ${HeartbeatSeconds}s)"
    if ($pings -lt 2) {
      Write-Host "    TOO FEW PINGS: the configured heartbeat interval was not applied"
      throw "http stub selftest failed (heartbeat)"
    }
  }

  $log = Get-Content $stubLog -Raw -ErrorAction SilentlyContinue
  $fail = 0
  if ($log -notmatch "STUB SESSION ok") { Write-Host "    MISSING: STUB SESSION ok"; $fail = 1 }
  if ($log -notmatch "STUB POST ok") { Write-Host "    MISSING: STUB POST ok"; $fail = 1 }
  # A silent fall back to NOP (identity) would still pass the checks below, so pin
  # down the codec the stub actually selected for this session.
  if ($log -notmatch "STUB ENCODER $($plan.expect)") {
    Write-Host "    MISSING: STUB ENCODER $($plan.expect) (codec mismatch on the wire)"
    $fail = 1
  }
  if ($BeaconShell) {
    # Buffered shell over beacon: the output must arrive complete (contiguous
    # sequences) and the reader must reach EOF, which it can only do by parking on
    # the full queue rather than dropping a frame.
    if ($log -notmatch "STUB BEACON SHELL ok: frames=(\d+) gaps=(\d+) close_seq=(\d+)") {
      Write-Host "    MISSING: STUB BEACON SHELL ok (the buffered shell never completed)"
      $fail = 1
    } else {
      $frames = [int]$Matches[1]; $gaps = [int]$Matches[2]; $closeSeq = [int]$Matches[3]
      Write-Host ("    buffered shell: frames={0} gaps={1} close_seq={2}" -f $frames, $gaps, $closeSeq)
      if ($frames -le 64) {
        Write-Host "    TOO FEW FRAMES: $frames (must exceed the 64 slot queue to exercise backpressure)"
        $fail = 1
      }
      if ($gaps -ne 0) { Write-Host "    SEQUENCE GAPS: $gaps (a frame was dropped)"; $fail = 1 }
      if ($closeSeq -ne $frames) { Write-Host "    BAD CLOSE: terminal seq $closeSeq != $frames"; $fail = 1 }
    }
    if ($fail -ne 0) { throw "http stub selftest failed (beacon buffered shell)" }
    Write-Host "==> beacon buffered shell passed (backpressure, contiguous, closed)"
  } elseif ($Beacon) {
    # Beacon over HTTP: register, then a task handed out on one check-in must come
    # back as a result on a later one. This is the beacon脳http offline regression.
    if ($log -notmatch "STUB BEACON REGISTER ok") { Write-Host "    MISSING: STUB BEACON REGISTER ok"; $fail = 1 }
    if ($log -notmatch "STUB BEACON CHECKIN ok") { Write-Host "    MISSING: STUB BEACON CHECKIN ok"; $fail = 1 }
    if ($log -notmatch "STUB BEACON TASK queued") { Write-Host "    MISSING: STUB BEACON TASK queued"; $fail = 1 }
    if ($log -notmatch "STUB BEACON RESULT ok") {
      Write-Host "    MISSING: STUB BEACON RESULT ok (task result never uploaded)"
      $fail = 1
    }
    if ($fail -ne 0) { throw "http stub selftest failed (beacon case)" }
    Write-Host "==> beacon case passed (register + check-in + task + result)"
  } elseif ($ShellBurst) {
    # Burst case: many TunnelData frames must leave in few writes. The implant logs
    # "flushed N frames (M bytes)" per batch, the stub logs the peak number of
    # requests seen on a single connection (keep-alive).
    if ($log -notmatch "STUB SHELL ok") { Write-Host "    MISSING: STUB SHELL ok"; $fail = 1 }
    if ($log -notmatch "STUB BURST ok: frames=(\d+) peak_per_conn=(\d+)") {
      Write-Host "    MISSING: STUB BURST ok (the implant never posted tunnel frames)"
      $fail = 1
    } else {
      $peak = [int]$Matches[2]
      if ($peak -lt 2) {
        Write-Host "    TOO LOW: peak_per_conn=$peak (keep-alive is not in effect)"
        $fail = 1
      }
    }
    if ($implantLog -notmatch "flushed ([2-9]|\d{2,}) frames") {
      Write-Host "    MISSING: a multi-frame flush (batching is not in effect)"
      $fail = 1
    }
    if ($fail -ne 0) { throw "http stub selftest failed (burst case)" }
    Write-Host "==> burst case passed: tunnel frames were batched into few writes"
  } elseif ($Malformed -eq "near-limit") {
    # v0.21 boundary: a header block that fits the implant's 8 KiB read-ahead buffer must be
    # ACCEPTED. The stub deliberately sends no signed body here, so no task can run - what
    # matters is that the headers were not refused and the link survived.
    if ($log -notmatch "STUB POLL malformed: near-limit") {
      Write-Host "    MISSING: the stub never served the near-limit response"
      $fail = 1
    }
    if ($implantLog -match "response headers exceed") {
      Write-Host "    UNEXPECTED: a header block inside the limit was refused"
      $fail = 1
    }
    # The stub answers once and closes (like every malformed mode), so the link does drop -
    # what proves acceptance is that the implant parsed the status line and the response.
    if ($implantLog -notmatch "poll status 200") {
      Write-Host "    MISSING: the implant never accepted the near-limit response"
      $fail = 1
    }
    if ($fail -ne 0) { throw "http stub selftest failed (near-limit was not accepted)" }
    Write-Host "==> boundary case passed: 'near-limit' (8148 byte header block) was accepted (poll status 200)"
  } elseif ($Malformed -eq "over-limit") {
    # v0.21 boundary: one step over the buffer, and the implant must say WHY it refused.
    if ($log -notmatch "STUB POLL malformed: over-limit") {
      Write-Host "    MISSING: the stub never served the over-limit response"
      $fail = 1
    }
    if ($log -match "STUB RESULT ok") {
      Write-Host "    UNEXPECTED: a task was dispatched from an over-limit response"
      $fail = 1
    }
    if ($implantLog -notmatch "response headers exceed") {
      Write-Host "    MISSING: the implant did not report the header limit"
      $fail = 1
    }
    if ($fail -ne 0) { throw "http stub selftest failed (over-limit was not reported)" }
    Write-Host "==> boundary case passed: 'over-limit' (8248 byte header block) was refused with a warning"
  } elseif ($Malformed -ne "") {
    # B1: a broken HTTP response must produce an error the operator can see, and the
    # implant must keep running (before the v0.17 parsing fixes these stalled for 30 s or
    # were dropped without a trace).
    if ($log -notmatch "STUB POLL malformed: $([regex]::Escape($Malformed))") {
      Write-Host "    MISSING: the stub never served the malformed response"
      $fail = 1
    }
    if ($log -match "STUB RESULT ok") {
      Write-Host "    UNEXPECTED: a task was dispatched from a malformed response"
      $fail = 1
    }
    if ($implantLog -notmatch "(chunk|chunked|malformed|bad response|short read|header line|status line|connection closed|http-c2)") {
      Write-Host "    MISSING: the implant did not report the malformed response"
      $fail = 1
    }
    if ($fail -ne 0) { throw "http stub selftest failed (malformed case: $Malformed)" }
    Write-Host "==> malformed case passed: '$Malformed' was rejected and reported"
  } elseif ($UnsignedBody) {
    # Negative case: the poll body carries no valid minisign signature, so the
    # implant must drop it. Passing this means the signature check is live.
    if ($log -match "STUB RESULT ok") {
      Write-Host "    UNEXPECTED: STUB RESULT ok (an unverified body was dispatched)"
      $fail = 1
    }
    if ($implantLog -notmatch "signature invalid") {
      Write-Host "    MISSING: the implant did not report the bad signature"
      $fail = 1
    }
    if ($fail -ne 0) { throw "http stub selftest failed (negative case)" }
    Write-Host "==> negative case passed: the unsigned poll body was rejected"
  } else {
    if ($log -notmatch "STUB RESULT ok") {
      Write-Host "    MISSING: STUB RESULT ok (task dispatch + result upload)"
      $fail = 1
    }
    if ($log -notmatch "STUB POLL ok: \d+ bytes \(signed=true\)") {
      Write-Host "    MISSING: a signed poll body"
      $fail = 1
    }
    if ($fail -ne 0) { throw "http stub selftest failed" }
    Write-Host "==> http stub selftest passed (session + authenticated post, encoder $($plan.expect))"
  }
} finally {
  if ($stub -and -not $stub.HasExited) { Stop-Process -Id $stub.Id -Force }
  Remove-Item Env:STUB_ADDR, Env:STUB_SERVER_ID, Env:STUB_PEER_ID, Env:STUB_COOKIE, Env:STUB_ENC_MAP, Env:STUB_SIGN, Env:STUB_SIGNER_PUB, Env:STUB_SHELL, Env:STUB_TASK, Env:STUB_MALFORMED -ErrorAction SilentlyContinue
}
