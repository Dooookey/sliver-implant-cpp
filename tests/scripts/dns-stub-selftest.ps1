# dns-stub-selftest.ps1 - offline regression for the DNS C2 channel.
#
# Starts tests/gzipfix's DNS stub (real age key exchange, CipherContext, minisign
# signed responses, base32 subdomains, base64 TXT payloads), builds an implant
# pointed at it with dns://smoke.test?resolvers=..., runs it and asserts the
# session handshake plus at least one authenticated upload and one dispatched task.
#
#   powerShell -NoProfile -ExecutionPolicy Bypass -File tests\scripts\dns-stub-selftest.ps1 -Port 5353
param(
  [int]$Port = 5353,
  [string]$Address = "127.0.0.1",
  [string]$Parent = "smoke.test",
  # Negative case: the stub signs nothing, so the implant must refuse the session
  # init reply (74 byte minisign check on the downstream direction).
  [switch]$UnsignedBody,
  # Block-level retry case (v0.19): answer NXDOMAIN for the n-th downstream block request.
  # The implant must re-ask that one block and still complete the message.
  [int]$DropBlock = 0,
  [string]$DropUpstreamBlock = ""
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$build = Join-Path $root "build"
$work = Join-Path $build "dns-implant"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue

Write-Host "==> building the stub + fixtures"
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

Write-Host "==> starting the DNS stub on ${Address}:${Port}"
$env:STUB_DNS_ADDR = "${Address}:${Port}"
$env:STUB_DNS_PARENT = $Parent
$env:STUB_SERVER_ID = $serverId
$env:STUB_PEER_ID = $peerId
$env:STUB_SIGN = $(if ($UnsignedBody) { "0" } else { "1" })
$signerPub = Join-Path $build "dns-stub-signer.pub"
Remove-Item -Force $signerPub -ErrorAction SilentlyContinue
$env:STUB_SIGNER_PUB = $signerPub
# Queue one Ls request: Envelope{ID=42, Type=5 (LsReq), Data={Path="."}}.
$env:STUB_TASK = "082a10051a030a012e"
# v0.21: block-drop and upstream-drop are independent fixtures.
if ($DropBlock -gt 0) { $env:STUB_DROP_BLOCK = "$DropBlock" }
if ($DropUpstreamBlock) { $env:STUB_DROP_UPSTREAM_BLOCK = $DropUpstreamBlock }
$stubLog = Join-Path $build "dns-stub.log"
$stub = Start-Process -FilePath (Join-Path $build "gzipfix.exe") -ArgumentList "dnsstub" `
  -PassThru -NoNewWindow -RedirectStandardOutput $stubLog `
  -RedirectStandardError (Join-Path $build "dns-stub.err")

try {
  Start-Sleep -Seconds 2
  if (-not (Test-Path $signerPub)) { throw "the DNS stub did not write its minisign public key" }
  $serverMinisignPub = (Get-Content $signerPub -Raw).Trim()

  Write-Host "==> writing the build configuration"
  $config = @{
    name                  = "dns-implant"
    build_id              = "dns-selftest"
    strategy              = "s"
    beacon                = $false
    poll_timeout          = 0
    reconnect_interval_ns = 60000000000
    beacon_interval_ns    = 0
    beacon_jitter_ns      = 0
    max_connection_errors = 1000
    features              = @{ mtls = $false; http = $false; dns = $true; wg = $false; pivot = $false }
    # The first resolver is a closed port on purpose: the channel has to send to all
    # resolvers in parallel and take the first answer, so a dead entry must not stall
    # (or fail) the exchange.
    c2                    = @(@{ url = "dns://${Parent}?resolvers=${Address}:9,${Address}:${Port}&timeout=3000" })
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
      "-DSLIVER_CONFIG_JSON=$configPath" -DIMPLANT_FORMAT=exe -DIMPLANT_DEBUG_LOG=ON -DBUILD_TESTING=OFF
  if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }
  & cmake --build $work --config Release
  if ($LASTEXITCODE -ne 0) { throw "cmake build failed" }

  $exe = Join-Path $work "bin\implant.exe"
  Write-Host "==> running the implant against the DNS stub"
  $outFile = Join-Path $root "build\dns-implant-stdout.log"
$errFile = Join-Path $root "build\dns-implant-stderr.log"
Remove-Item -Force $outFile, $errFile -ErrorAction SilentlyContinue
$proc = Start-Process -FilePath $exe -PassThru -RedirectStandardOutput $outFile -RedirectStandardError $errFile
  # Event driven, not a fixed sleep. With -DropBlock 3 the implant spends about 16 s inside the
  # per-block retry before the task result is even sent, so a 20 s wall clock left about 4 s for
  # the upload and the step failed with "the task result never arrived" while the implant was
  # demonstrably still working (build/dns-implant-stderr.log ends mid-transfer). Wait for the
  # stub to report the result, with a deadline so a real failure still fails.
  Start-Sleep -Seconds 5
  $resultDeadline = (Get-Date).AddSeconds(45)
  while (-not $proc.HasExited -and (Get-Date) -lt $resultDeadline) {
    $stubSoFar = Get-Content $stubLog -Raw -ErrorAction SilentlyContinue
    if ($stubSoFar -match "STUB DNS RESULT ok") { break }
    Start-Sleep -Milliseconds 250
  }
  if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Milliseconds 500
  $out = @()
  if (Test-Path $outFile) { $out += Get-Content $outFile }
  if (Test-Path $errFile) { $out += Get-Content $errFile }
  $out | ForEach-Object { Write-Host $_ }
  $implantLog = ($out -join "`n")

  $log = Get-Content $stubLog -Raw -ErrorAction SilentlyContinue
  $fail = 0
  if ($UnsignedBody) {
    # The stub always creates its own session; what must NOT happen is the implant
    # using it, i.e. any authenticated upload reaching the stub.
    if ($log -match "STUB DNS ENVELOPE ok|STUB DNS RESULT ok") {
      Write-Host "    UNEXPECTED: an unsigned session was used (uploads reached the stub)"
      $fail = 1
    }
    if ($implantLog -notmatch "signature invalid|session establish failed|establish failed") {
      Write-Host "    MISSING: the implant did not reject the unsigned init reply"
      $fail = 1
    }
    if ($fail -ne 0) { throw "dns stub selftest failed (negative case)" }
    Write-Host "==> negative case passed: the unsigned init reply was rejected"
  } else {
    if ($log -notmatch "STUB DNS INIT ok") { Write-Host "    MISSING: STUB DNS INIT ok"; $fail = 1 }
    # v0.21: an in-transit loss of the first upstream chunk must be reported by the server
    # and repaired with a targeted resend - not by resending the whole envelope.
    if ($DropUpstreamBlock) {
      if ($log -notmatch "STUB DNS DROP UPSTREAM: start=0") {
        Write-Host "    MISSING: the stub never swallowed the first upstream chunk"
        $fail = 1
      }
      if ($log -notmatch "STUB DNS MISSING:") {
        Write-Host "    MISSING: the stub never reported missing ranges"
        $fail = 1
      }
      if ($implantLog -notmatch "server reports 1 missing range\(s\)".Replace('\\', '')) {
        Write-Host "    MISSING: the implant never acted on the missing-range report"
        $fail = 1
      }
      if ($implantLog -match "failed, resending the whole envelope") {
        Write-Host "    UNEXPECTED: fell back to a whole-envelope resend"
        $fail = 1
      }
      if ($log -notmatch "STUB DNS RESULT ok") {
        Write-Host "    MISSING: the task result never arrived after the repair"
        $fail = 1
      }
    }
    if ($DropBlock -gt 0) {
      # The one dropped block must be visible, and the message must still complete: that is
      # the whole point of the per-block retry.
      if ($log -notmatch "STUB DNS DROP BLOCK: #$DropBlock") {
        Write-Host "    MISSING: the stub never dropped block #$DropBlock"
        $fail = 1
      }
      if ($log -notmatch "STUB DNS ENVELOPE ok") {
        Write-Host "    MISSING: the message did not complete despite the retry"
        $fail = 1
      }
      if ($implantLog -notmatch "fetching \d+ block") {
        Write-Host "    MISSING: the implant never fetched the message in blocks"
        $fail = 1
      }
      # k >= 3 walks dns_ask() through its three internal attempts, so the *outer*
      # per-block retry must fire and then succeed: that is the whole point of C2.
      if ($DropBlock -ge 3) {
        if ($implantLog -notmatch "block \d+/\d+ failed \(attempt 1/3\)") {
          Write-Host "    MISSING: the outer per-block retry never fired"
          $fail = 1
        }
        if ($implantLog -notmatch "asking block start=0 stop=\d+ \(attempt 2/3\)") {
          Write-Host "    MISSING: the retry did not re-ask the same block"
          $fail = 1
        }
        if ($log -notmatch "STUB DNS DROP BLOCK: #$DropBlock") {
          Write-Host "    MISSING: the stub dropped fewer than $DropBlock block requests"
          $fail = 1
        }
      }
      if ($implantLog -match "reconnect in|connection closed") {
        Write-Host "    UNEXPECTED: the link dropped over one lost block"
        $fail = 1
      }
    }
    # Multi-resolver: the first entry is a closed port, so the answer must come from
    # the second one and the channel must say so.
    if ($implantLog -notmatch "answered by resolver") {
      Write-Host "    MISSING: the answer was not attributed to a resolver (parallel path)"
      $fail = 1
    } else {
      Write-Host "    multi-resolver ok: the dead first resolver did not stall the exchange"
    }
    if ($log -notmatch "STUB DNS ENVELOPE ok|STUB DNS RESULT ok") {
      Write-Host "    MISSING: an authenticated upload (register envelope)"
      $fail = 1
    }
    if ($log -notmatch "STUB DNS POLL ok") { Write-Host "    MISSING: STUB DNS POLL ok"; $fail = 1 }
    if ($log -notmatch "STUB DNS RESULT ok") {
      Write-Host "    MISSING: STUB DNS RESULT ok (task dispatch + result upload)"
      $fail = 1
    }
    if ($fail -ne 0) { throw "dns stub selftest failed" }
    Write-Host "==> dns stub selftest passed (init + upload + poll + task result)"
  }
} finally {
  if ($stub -and -not $stub.HasExited) { Stop-Process -Id $stub.Id -Force }
  Remove-Item Env:STUB_DNS_ADDR, Env:STUB_DNS_PARENT, Env:STUB_SERVER_ID, Env:STUB_PEER_ID, Env:STUB_SIGN, Env:STUB_SIGNER_PUB, Env:STUB_TASK -ErrorAction SilentlyContinue
}
