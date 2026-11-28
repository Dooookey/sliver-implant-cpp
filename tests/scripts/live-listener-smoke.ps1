# live-listener-smoke.ps1 - end-to-end smoke against a REAL sliver-server listener.
#
# Offline stubs (http-stub-selftest / inject-config-selftest) prove the protocol
# byte for byte, but they cannot prove that the artifact built by the server's own
# generate-cpp talks to the server's own listener. This script closes that gap:
#
#   server console -> <listener> --lport N
#                  -> generate-cpp [beacon] --<scheme> <addr> --name smoke-...
#                  -> run the artifact
#                  -> sessions/beacons   (is it online?)
#                  -> use <id>; cd <markers>; ls   (does a command round trip?)
#
#   pwsh -File tests/scripts/live-listener-smoke.ps1                     # mtls + session
#   pwsh -File tests/scripts/live-listener-smoke.ps1 -Listener http
#   pwsh -File tests/scripts/live-listener-smoke.ps1 -Mode beacon -Listener http
#   pwsh -File tests/scripts/live-listener-smoke.ps1 -Implant <exe>      # skip generate-cpp
#   pwsh -File tests/scripts/live-listener-smoke.ps1 -All                 # all 4 combos
#
# Requirements: sliver-server.exe built from this repo
#   go build -tags "go_sqlite server" -o sliver-server.exe ./server
# and cmake + MSVC on PATH (generate-cpp shells out to them).
#
# Pitfalls this script already handles (each one cost a debugging session):
#   * the server PERSISTS listeners and restarts them on boot, so a reused root
#     dir makes `<listener> --lport N` fail with "port N is in use". Every run
#     gets a fresh root dir under $Work.
#   * the artifact does NOT land where --save points in a restricted shell; the
#     deterministic path is <slivers>/<os>/<arch>/<name>/bin/<name>.exe.
#   * MSBuild writes into %TEMP%; a sandboxed/redirected shell needs TEMP/TMP
#     pointed at a writable dir or cmake configure dies with MSB6003.
#   * the console prints ANSI + spinner frames, so output is stripped before any
#     matching happens.
param(
  [string]$Server = "",
  [ValidateSet("mtls", "http", "https", "dns")][string]$Listener = "mtls",
  [ValidateSet("session", "beacon")][string]$Mode = "session",
  [int]$Port = 0,
  [int]$TimeoutSec = 300,
  [string]$Work = "",
  [string]$Implant = "",
  [switch]$KeepWork,
  # Also drive an interactive shell over the tunnel: `shell cmd.exe`, type an
  # echo marker and wait for it to come back. On beacon this exercises the
  # buffered shell path (frames queued and delivered on later check-ins).
  [switch]$ShellCheck,
  # Run the whole matrix (4 combinations) by re-invoking this script per combo.
  [switch]$All
)

$ErrorActionPreference = "Stop"
$script:failures = @()

if ($All) {
  $shell = (Get-Process -Id $PID).Path
  if (-not $shell) { $shell = "powershell.exe" }
  $results = @()
  foreach ($pair in @(
      @{ l = "mtls"; m = "session" }, @{ l = "http"; m = "session" },
      @{ l = "https"; m = "session" },
      @{ l = "mtls"; m = "beacon" }, @{ l = "http"; m = "beacon" },
      @{ l = "https"; m = "beacon" },
      @{ l = "dns"; m = "session" }, @{ l = "dns"; m = "beacon" })) {
    Write-Host ""
    Write-Host "########### live smoke: $($pair.l) x $($pair.m) ###########"
    $childArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $PSCommandPath,
      "-Listener", $pair.l, "-Mode", $pair.m, "-TimeoutSec", $TimeoutSec)
    if ($Server -ne "") { $childArgs += @("-Server", $Server) }
    if ($Work -ne "") { $childArgs += @("-Work", $Work) }
    if ($KeepWork) { $childArgs += "-KeepWork" }
    & $shell @childArgs
    $results += [pscustomobject]@{ Combo = "$($pair.l) x $($pair.m)"; Ok = ($LASTEXITCODE -eq 0) }
  }
  Write-Host ""
  Write-Host "########### live smoke matrix ###########"
  foreach ($r in $results) {
    Write-Host ("  {0,-16} {1}" -f $r.Combo, $(if ($r.Ok) { "PASS" } else { "FAIL" }))
  }
  $bad = @($results | Where-Object { -not $_.Ok })
  if ($bad.Count -ne 0) { throw "live smoke matrix failed: $($bad.Combo -join ', ')" }
  Write-Host "==> live smoke matrix passed ($($results.Count) combinations)"
  return
}

function Fail([string]$msg) {
  $script:failures += $msg
  Write-Host "    FAIL: $msg"
}

function Strip-Ansi([string]$s) {
  return ($s -replace "`e\[[0-9;]*[A-Za-z]", "" -replace "`e\[2K", "")
}

function Get-FreePort {
  $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
  $l.Start()
  $p = ([System.Net.IPEndPoint]$l.LocalEndpoint).Port
  $l.Stop()
  return $p
}

# --- paths ---------------------------------------------------------------
$scriptDir = $PSScriptRoot
$implantRepo = (Resolve-Path (Join-Path $scriptDir "..\..")).Path      # .../implant-cpp
$sliverRepo = (Resolve-Path (Join-Path $implantRepo "..")).Path        # .../sliver
if ($Server -eq "") { $Server = Join-Path $sliverRepo "sliver-server.exe" }
if (-not (Test-Path $Server)) {
  throw "sliver-server.exe not found at '$Server' (build it: go build -tags `"go_sqlite server`" -o sliver-server.exe ./server)"
}
if ($Work -eq "") { $Work = Join-Path $sliverRepo "build\live-smoke" }
$runDir = Join-Path $Work ("{0}-{1}-{2}" -f $Listener, $Mode, (Get-Date -Format "HHmmss"))
# The server unpacks ~240 MB of Go/Zig toolchain into a fresh root dir, which costs
# a minute per run, so the root is shared. Its sliver.db carries persisted
# listeners (they are restarted on boot and then "port in use" bites us), so the
# database is dropped before every run instead of the whole directory.
$sharedRoot = Join-Path $Work "_shared\root"
$sharedClient = Join-Path $Work "_shared\client"
$rootDir = $sharedRoot
$clientDir = $sharedClient
$tempDir = Join-Path $runDir "temp"
# SLIVER_SLIVERS_DIR MUST live under SLIVER_ROOT_DIR: generate.ImplantBuildSave
# rejects an artifact outside the root ("invalid path ... is not a subdirectory of
# ..."), and without that DB row the listener cannot map the implant's signing key
# and kills the session with "unknown implant signature key". The failure is only
# visible in the server log, which is exactly why the smoke asserts the round trip.
$sliversDir = Join-Path $rootDir "slivers"
$markersDir = Join-Path $runDir "markers"
foreach ($d in @($rootDir, $clientDir, $tempDir, $sliversDir, $markersDir)) {
  New-Item -ItemType Directory -Force -Path $d | Out-Null
}
foreach ($dbFile in @("sliver.db", "sliver.db-shm", "sliver.db-wal")) {
  Remove-Item -Force (Join-Path $rootDir $dbFile) -ErrorAction SilentlyContinue
}
Remove-Item -Recurse -Force (Join-Path $rootDir "logs") -ErrorAction SilentlyContinue
$markerName = "smoke-marker.txt"
Set-Content -Path (Join-Path $markersDir $markerName) -Value "live smoke" -NoNewline

if ($Port -eq 0) { $Port = Get-FreePort }
# A unique name per run: a leftover implant from an earlier run keeps a handle on
# its artifact, and cppbuild then fails with "The process cannot access the file".
# Unique names also make the cleanup unambiguous.
$runToken = -join ((1..4) | ForEach-Object { "{0:x}" -f (Get-Random -Maximum 16) })
$name = "smoke-$Listener-$Mode-$runToken"
$osName = "windows"; $arch = "amd64"

# Sweep leftovers from earlier runs before touching the build tree.
Get-Process -ErrorAction SilentlyContinue |
  Where-Object { $_.ProcessName -like "smoke-*" } |
  ForEach-Object { Write-Host "    (killing leftover $($_.ProcessName) pid $($_.Id))"; Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }

Write-Host "==> live smoke: listener=$Listener mode=$Mode port=$Port"
Write-Host "    server : $Server"
Write-Host "    run dir: $runDir"

# --- environment for the server (and everything it spawns) ---------------
$env:SLIVER_ROOT_DIR = $rootDir
$env:SLIVER_CLIENT_ROOT_DIR = $clientDir
$env:TEMP = $tempDir
$env:TMP = $tempDir
$env:SLIVER_CPP_SRC = $implantRepo
$env:SLIVER_SLIVERS_DIR = $sliversDir
$env:SLIVER_CMAKE = (Get-Command cmake -ErrorAction SilentlyContinue).Source
if (-not $env:SLIVER_CMAKE) { throw "cmake not found on PATH (generate-cpp needs it)" }

# --- console driver ------------------------------------------------------
# The output callback runs in its own runspace, so a plain `$text += ...` there
# races with the main thread and silently loses output (symptom: the banner looks
# missing even though the server printed it). A ConcurrentQueue plus a main-thread
# drain keeps the buffer consistent.
$sync = [hashtable]::Synchronized(@{})
$sync.queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
$script:console = New-Object System.Text.StringBuilder
$script:drainLine = ""
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $Server
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$srv = New-Object System.Diagnostics.Process
$srv.StartInfo = $psi
Register-ObjectEvent -InputObject $srv -EventName OutputDataReceived -Action {
  param($s, $e) if ($null -ne $e.Data) { $sync.queue.Enqueue($e.Data) }
} | Out-Null
Register-ObjectEvent -InputObject $srv -EventName ErrorDataReceived -Action {
  param($s, $e) if ($null -ne $e.Data) { $sync.queue.Enqueue("[err] " + $e.Data) }
} | Out-Null
$srv.Start() | Out-Null
$srv.BeginOutputReadLine()
$srv.BeginErrorReadLine()

function Drain-Console {
  $line = $null
  while ($sync.queue.TryDequeue([ref]$line)) {
    [void]$script:console.AppendLine($line)
  }
}

function Console-Text {
  Drain-Console
  return $script:console.ToString()
}

$implantProc = $null
try {
  function Send-Console([string]$cmd) {
    Drain-Console; [void]$script:console.AppendLine(""); [void]$script:console.AppendLine(">>> $cmd")
    $srv.StandardInput.WriteLine($cmd)
    $srv.StandardInput.Flush()
  }

  # Returns the console output produced after the given marker.
  function Output-Since([int]$offset) {
    return (Strip-Ansi (console-text).Substring($offset))
  }

  function Wait-For([string]$pattern, [int]$seconds, [int]$offset = 0) {
    $until = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $until) {
      $tail = Output-Since $offset
      if ($tail -match $pattern) { return $tail }
      Start-Sleep -Milliseconds 500
    }
    return $null
  }

  # Readiness: poke with `version` until the reply shows up. Waiting for the banner
  # to arrive on its own does not work - the console only flushes after it has been
  # handed a command (verified: 300 s of silence, then the banner appears the
  # moment `version` is sent).
  $ready = $false
  $announced = $false
  $until = (Get-Date).AddSeconds(300)
  while (-not $ready -and (Get-Date) -lt $until) {
    if (-not $announced -and (Strip-Ansi (console-text)) -match "Unpacking assets") {
      Write-Host "    (the server is unpacking its Go/Zig toolchain, first run only)"
      $announced = $true
    }
    $off = (console-text).Length
    Send-Console "version"
    Start-Sleep -Seconds 2
    if ((Output-Since $off) -match "Server v") { $ready = $true }
  }
  if (-not $ready) { throw "the server console never answered" }
  Write-Host "==> server console is up"

  # 1) listener
  $off = (console-text).Length
  if ($Listener -eq "mtls") {
    Send-Console "mtls --lport $Port"
  } elseif ($Listener -eq "dns") {
    # A DNS listener is authoritative for the parent domain; pointing the implant's
    # resolver at 127.0.0.1:$Port makes the loop local with no recursion needed.
    Send-Console "dns --domains smoke.test --lhost 127.0.0.1 --lport $Port"
  } elseif ($Listener -eq "https") {
    Send-Console "https --lhost 127.0.0.1 --lport $Port --domain 127.0.0.1"
  } else {
    Send-Console "http --lhost 127.0.0.1 --lport $Port --domain 127.0.0.1"
  }
  if (-not (Wait-For "Successfully started job|already exists|in use" 30 $off)) {
    Fail "the $Listener listener did not start"
  } elseif ((Output-Since $off) -match "in use|already exists") {
    Fail "port $Port was already in use (persisted listener? use a fresh -Work dir)"
  } else {
    Write-Host "==> $Listener listener started on port $Port"
  }

  # 2) generate
  $artifact = Join-Path $sliversDir "$osName\$arch\$name\bin\$name.exe"
  if ($Implant -ne "") {
    $artifact = (Resolve-Path $Implant).Path
    Write-Host "==> reusing artifact: $artifact"
  } else {
    # --mtls takes host:port; --http takes the full URL (the scheme picks plain
    # HTTP vs HTTPS, exactly like the documented generate-cpp usage).
    if ($Listener -eq "mtls") {
      $c2 = "127.0.0.1:$Port"; $flag = "--mtls"
    } elseif ($Listener -eq "dns") {
      $c2 = "dns://smoke.test?resolvers=127.0.0.1:$Port"; $flag = "--dns"
    } elseif ($Listener -eq "https") {
      # The scheme picks TLS: --http takes the full URL.
      $c2 = "https://127.0.0.1:$Port"; $flag = "--http"
    } else {
      $c2 = "http://127.0.0.1:$Port"; $flag = "--http"
    }
    $gen = "generate-cpp"
    if ($Mode -eq "beacon") { $gen = "generate-cpp beacon --seconds 5 --jitter 1" }
    $gen = "$gen $flag $c2 --os $osName --arch $arch --format exe --debug --name $name"
    $off = (console-text).Length
    Send-Console $gen
    Write-Host "    $gen"
    $until = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $until -and -not (Test-Path $artifact)) {
      $tail = Output-Since $off
      if ($tail -match "rpc error|Failed to save|cmake .* failed") {
        Fail ("generate-cpp reported: " + (($tail -split "`r?`n") | Where-Object { $_ -match "rpc error|Failed|failed" } | Select-Object -Last 1))
        throw "generate-cpp failed"
      }
      Start-Sleep -Seconds 2
    }
    if (-not (Test-Path $artifact)) {
      Fail "generate-cpp produced no artifact at $artifact"
      throw "generate-cpp failed"
    }
  }
  Write-Host ("==> artifact: {0} ({1} bytes)" -f $artifact, (Get-Item $artifact).Length)

  # 3) run the implant
  $impOut = Join-Path $runDir "implant.out"
  $impErr = Join-Path $runDir "implant.err"
  $implantProc = Start-Process -FilePath $artifact -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput $impOut -RedirectStandardError $impErr
  Write-Host "==> implant started (pid $($implantProc.Id))"

  # 4) is it online?
  $listCmd = if ($Mode -eq "session") { "sessions" } else { "beacons" }
  $off = (console-text).Length
  $seen = $null
  $until = (Get-Date).AddSeconds(90)
  while ((Get-Date) -lt $until) {
    Send-Console $listCmd
    Start-Sleep -Seconds 2
    $tail = Output-Since $off
    if ($tail -match [regex]::Escape($name)) { $seen = $tail; break }
  }
  if (-not $seen) {
    Fail "$Mode never appeared in `$listCmd` (implant stderr: $(Get-Content $impErr -Raw -ErrorAction SilentlyContinue))"
    throw "implant did not check in"
  }
  Write-Host "==> $Mode is online"

  # Session/beacon ids are short hex tokens (e.g. "eb2e3cab"), not UUIDs: match the
  # event line first ("Session <id> <name> ...") and fall back to the table row
  # ("<id>   <name>   mtls ...").
  $id = $null
  $nameEsc = [regex]::Escape($name)
  foreach ($line in ($seen -split "`r?`n")) {
    if ($line -match "(?:Session|Beacon)\s+([0-9a-f]{6,16})\s+$nameEsc") { $id = $Matches[1]; break }
  }
  if (-not $id) {
    foreach ($line in ($seen -split "`r?`n")) {
      if ($line -match "^\s*([0-9a-f]{6,16})\s+$nameEsc\b") { $id = $Matches[1]; break }
    }
  }
  if (-not $id) { Fail "could not parse the $Mode id"; throw "no $Mode id" }
  Write-Host "==> $Mode id: $id"

  # 5) command round trip: cd into the marker dir and list it
  $markerPath = $markersDir -replace '\\', '/'
  $off = (console-text).Length
  Send-Console "use $id"
  Start-Sleep -Seconds 2
  Send-Console "cd $markerPath"
  Start-Sleep -Seconds 2
  Send-Console "ls"
  $tail = Wait-For ([regex]::Escape($markerName)) 60 $off
  if (-not $tail) {
    Fail "``ls`` never returned the marker file ($markerName)"
    throw "no ls output"
  }
  Write-Host "==> ls returned $markerName"

  # 6) a second command proves the tunnel is still healthy (not a one-shot).
  # The server renders Windows paths with backslashes, so compare with separators
  # normalised on both sides.
  $off = (console-text).Length
  Send-Console "pwd"
  $ok = $false
  $until = (Get-Date).AddSeconds(60)
  while (-not $ok -and (Get-Date) -lt $until) {
    $tailNorm = (Output-Since $off) -replace '\\', '/'
    if ($tailNorm -match [regex]::Escape($markerPath)) { $ok = $true; break }
    Start-Sleep -Milliseconds 500
  }
  if (-not $ok) {
    Fail "``pwd`` did not return $markerPath"
  } else {
    Write-Host "==> pwd returned the marker dir"
  }

  # 7) interactive shell round trip (optional). On beacon this is the buffered
  # shell: the child's output is queued and delivered on later check-ins, so the
  # marker comes back a few intervals after it is typed.
  if ($ShellCheck) {
    $off = (console-text).Length
    Send-Console "shell cmd.exe"
    if (-not $ShellNoDelay) {
      Start-Sleep -Seconds 8
    }
    Send-Console "echo smoke-shell-marker"
    if (-not (Wait-For "smoke-shell-marker" 90 $off)) {
      Fail "the shell never echoed back the marker"
    } else {
      Write-Host "==> shell echoed back the marker"
    }
    Send-Console "exit"
    Start-Sleep -Seconds 2
  }
}
catch {
  # An abort is a failure: without this the script would report "passed" after
  # throwing out of the happy path.
  $script:failures += "aborted: $($_.Exception.Message)"
  Write-Host "    (aborted: $($_.Exception.Message))"
  if ($srv.HasExited) {
    Write-Host "    (the server process exited with code $($srv.ExitCode))"
  }
  Write-Host "    console bytes captured: $((console-text).Length)"
}
finally {
  if ($implantProc -and -not $implantProc.HasExited) {
    Stop-Process -Id $implantProc.Id -Force -ErrorAction SilentlyContinue
  }
  try {
    $srv.StandardInput.WriteLine("exit"); $srv.StandardInput.Flush()
    Start-Sleep -Seconds 2
  } catch { }
  if (-not $srv.HasExited) { $srv.Kill() }
  Get-Process -Name $name -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Get-Process -Name "implant" -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path.StartsWith($runDir) } |
    Stop-Process -Force -ErrorAction SilentlyContinue

  if ($script:failures.Count -ne 0) {
    Write-Host ""
    Write-Host "===== 濠㈡儼绮剧憴锔界▔婵犱胶鐟撻柡鍌氭祫缁辨瑩骞掕閸╂宕ｉ弶璺ㄥ暡闂侇噮鐓夌槐?====="
    $tail = Strip-Ansi (console-text)
    ($tail -split "`r?`n") | Select-Object -Last 40 | ForEach-Object { Write-Host "  $_" }
    Write-Host "===== implant stderr ====="
    Get-Content (Join-Path $runDir "implant.err") -ErrorAction SilentlyContinue |
      Select-Object -Last 20 | ForEach-Object { Write-Host "  $_" }
  }
  if (-not $KeepWork -and $script:failures.Count -eq 0) {
    Remove-Item -Recurse -Force $runDir -ErrorAction SilentlyContinue
  } else {
    Write-Host "    work dir kept: $runDir"
  }
}

if ($script:failures.Count -ne 0) {
  throw "live listener smoke failed: $($script:failures -join '; ')"
}
Write-Host "==> live listener smoke passed ($Listener x $Mode)"
