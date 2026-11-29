# tests/scripts/soak.ps1 - long-run stability gate.
#
# Runs periodic commands over ONE session and asserts (a) every command produces output
# and (b) the session id never changes. The verdict uses a unique marker file inside a
# dedicated directory: earlier versions looked for "System32" in `ls C:/Windows`, which
# produced false failures on machines where the listing differed.
#
#   .\tests\scripts\soak.ps1 -Listener https -Port 37010 -Minutes 5
#   .\tests\scripts\soak.ps1 -All -Minutes 3
#
# Exit code 0 only when every iteration produced output and no reconnect marker appeared.
param(
  [ValidateSet("http", "https", "mtls", "dns")][string]$Listener = "https",
  [switch]$All,
  [int]$Port = 0,
  [int]$Minutes = 5,
  [int]$Iterations = 0,
  [int]$EverySec = 8
)
$ErrorActionPreference = "Continue"
# Scripts live in <sliver>/implant-cpp/tests/scripts: the implant checkout is two levels up
# and the server binary lives in the sliver checkout one level above that. Getting this
# wrong used to leave $srv unstarted, every Send a silent no-op, and the soak "passed".
$cppRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$repo = Split-Path -Parent $cppRoot
if (-not (Test-Path (Join-Path $repo "sliver-server.exe"))) {
  Write-Host "soak: sliver-server.exe not found under $repo" -ForegroundColor Red
  exit 2
}

function Run-Soak([string]$L, [int]$P) {
  # Progress goes to the host and success goes through $script:runOk: returning strings
  # from a function whose caller writes `if (-not (Run-Soak ...))` made PowerShell treat
  # the whole output as the condition value, so every line was swallowed and the script
  # exited 0 without doing anything.
  $script:runOk = $true
  $work = Join-Path $repo "build\soak-$L"
  $root = Join-Path $repo "build\live-smoke\_shared\root"
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
  foreach ($d in @($work, (Join-Path $work "client"), (Join-Path $work "temp"), (Join-Path $work "markers"), $root)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
  }
  foreach ($f in @("sliver.db","sliver.db-shm","sliver.db-wal")) {
    Remove-Item -Force (Join-Path $root $f) -ErrorAction SilentlyContinue
  }
  Remove-Item -Recurse -Force (Join-Path $root "logs") -ErrorAction SilentlyContinue

  $env:SLIVER_ROOT_DIR = $root
  $env:SLIVER_CLIENT_ROOT_DIR = Join-Path $work "client"
  $env:TEMP = Join-Path $work "temp"; $env:TMP = $env:TEMP
  $env:SLIVER_CPP_SRC = $cppRoot
  $env:SLIVER_SLIVERS_DIR = Join-Path $root "slivers"
  $env:SLIVER_CMAKE = (Get-Command cmake).Source

  $name = "soak$L-" + (Get-Date -Format "HHmmss")
  $markersDir = Join-Path $work "markers"
  $markerName = "soak-marker-$L.txt"
  Set-Content -Path (Join-Path $markersDir $markerName) -Value "soak" -NoNewline

  $queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
  $script:console = New-Object System.Text.StringBuilder
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = Join-Path $repo "sliver-server.exe"
  $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
  $srv = New-Object System.Diagnostics.Process; $srv.StartInfo = $psi
  # The -Action block runs in its own scope: pass the queue through -MessageData, otherwise
  # $queue is $null there and the reader silently drops every line (the soak then "passes"
  # without ever seeing output - exactly the failure mode these scripts exist to catch).
  Register-ObjectEvent -InputObject $srv -EventName OutputDataReceived -MessageData $queue -Action {
    param($s, $e)
    if ($null -ne $e.Data) { $event.MessageData.Enqueue($e.Data) }
  } | Out-Null
  Register-ObjectEvent -InputObject $srv -EventName ErrorDataReceived -MessageData $queue -Action {
    param($s, $e)
    if ($null -ne $e.Data) { $event.MessageData.Enqueue("[err] " + $e.Data) }
  } | Out-Null
  $srv.Start() | Out-Null
  if ($srv.HasExited) {
    Write-Host "SOAK RESULT ($L): server did not start"
    $script:runOk = $false
    return
  }
  $srv.BeginOutputReadLine(); $srv.BeginErrorReadLine()

  $script:q = $queue
  $script:srvRef = $srv
  function Drain { $l = $null; while ($script:q.TryDequeue([ref]$l)) { [void]$script:console.AppendLine($l) } }
  function Send([string]$c) {
    Drain; [void]$script:console.AppendLine("`r`nsliver > $c")
    $script:srvRef.StandardInput.WriteLine($c); $script:srvRef.StandardInput.Flush()
  }
  function Text { Drain; return ($script:console.ToString() -replace "`e\[[0-9;]*[A-Za-z]", "" -replace "`e\[2K", "") }
  function Sec([int]$n) { Start-Sleep -Seconds $n; Drain | Out-Null }

  Start-Sleep -Seconds 2
  for ($i = 0; $i -lt 30; $i++) { Send "version"; Sec 2; if ((Text) -match "Server v") { break } }
  switch ($L) {
    "mtls"  { Send "mtls --lport $P" }
    "http"  { Send "http --lhost 127.0.0.1 --lport $P" }
    "https" { Send "https --lhost 127.0.0.1 --lport $P --domain 127.0.0.1" }
    "dns"   { Send "dns --domains soak.test --lhost 127.0.0.1 --lport $P" }
  }
  Sec 12
  $artifact = Join-Path $root "slivers\windows\amd64\$name\bin\$name.exe"
  switch ($L) {
    "mtls"  { Send "generate-cpp --mtls 127.0.0.1:$P --os windows --arch amd64 --format exe --debug --name $name" }
    "http"  { Send "generate-cpp --http `"http://127.0.0.1:$P`" --os windows --arch amd64 --format exe --debug --name $name" }
    "https" { Send "generate-cpp --http `"https://127.0.0.1:$P`" --os windows --arch amd64 --format exe --debug --name $name" }
    "dns"   { Send "generate-cpp --dns `"dns://soak.test?resolvers=127.0.0.1:$P`" --os windows --arch amd64 --format exe --debug --name $name" }
  }
  for ($i = 0; $i -lt 120 -and -not (Test-Path $artifact); $i++) { Sec 2 }
  if (-not (Test-Path $artifact)) {
    Write-Host "SOAK RESULT ($L): artifact-missing"
    if (-not $srv.HasExited) { $srv.Kill() }
    $script:runOk = $false
    return
  }
  $imp = Start-Process -FilePath $artifact -PassThru `
    -RedirectStandardOutput (Join-Path $work "imp.out") -RedirectStandardError (Join-Path $work "imp.err")

  $id = $null
  for ($i = 0; $i -lt 25 -and -not $id; $i++) {
    Sec 2; Send "sessions"
    if ((Text) -match "(?m)^\s*([0-9a-f]{6,16})\s+$name\b") { $id = $Matches[1] }
  }
  Write-Host "session id: $id"
  if ($id) {
    Send "use $id"; Sec 2
    Send ("cd " + ($markersDir -replace '\\', '/'))
    Sec 2
  }

  $rounds = if ($Iterations -gt 0) { $Iterations } else { [Math]::Max(1, [int](($Minutes * 60) / ($EverySec + 4))) }
  $ok = 0; $fail = 0
  for ($k = 1; $k -le $rounds; $k++) {
    $off = (Text).Length
    Send "ls"
    $waited = 0; $seen = $false
    while ($waited -lt ($EverySec * 2)) {
      Sec 2; $waited += 2
      if ((Text).Substring($off) -match [regex]::Escape($markerName)) { $seen = $true; break }
    }
    if ($seen) { $ok++ } else { $fail++ }
    Send "sessions"; Sec 2
    $now = if ((Text) -match "(?m)^\s*([0-9a-f]{6,16})\s+$name\b") { $Matches[1] } else { "<none>" }
    if ($now -ne $id) { "SESSION CHANGED at iteration ${k}: $id -> $now"; $fail++; break }
    Write-Host ("iter {0}/{1} : {2}" -f $k, $rounds, $(if ($seen) { "ok" } else { "NO OUTPUT" }))
  }

  Set-Content -Path (Join-Path $work "transcript.txt") -Value (Text) -Encoding UTF8
  $closed = 0
  $log = Join-Path $work "imp.err"
  if (Test-Path $log) {
    $closed = (Select-String -Path $log -Pattern "connection closed|reconnect in" | Measure-Object).Count
  }
  Write-Host "SOAK RESULT ($L): ok=$ok fail=$fail disconnect_markers=$closed"
  if ($imp -and -not $imp.HasExited) { Stop-Process -Id $imp.Id -Force -ErrorAction SilentlyContinue }
  Send "exit"; Sec 2
  if (-not $srv.HasExited) { $srv.Kill() }
  if ($fail -ne 0 -or $closed -ne 0) { $script:runOk = $false }
}

$listeners = if ($All) { @("http", "https", "mtls", "dns") } else { @($Listener) }
$allOk = $true
$base = if ($Port -gt 0) { $Port } else { 37010 }
foreach ($l in $listeners) {
  # An exception inside the run used to leave $allOk true and the script "passed" with no
  # output at all: always surface it as a failure.
  try {
    Run-Soak $l $base
    if (-not $script:runOk) { $allOk = $false }
  } catch {
    Write-Host ("SOAK RESULT ({0}): exception: {1}" -f $l, $_.Exception.Message) -ForegroundColor Red
    $allOk = $false
  }
  $base += 2
}
if (-not $allOk) { exit 1 }
exit 0
