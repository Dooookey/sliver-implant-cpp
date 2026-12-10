# tests/scripts/check-all.ps1 - one command that reproduces the release gate.
#
#   .\tests\scripts\check-all.ps1                 # ctest + three harnesses + size gate
#   .\tests\scripts\check-all.ps1 -WithSoak       # also runs a short four-channel soak
#   .\tests\scripts\check-all.ps1 -Build          # rebuild first
#
# Every step prints its own verdict and the script exits non-zero if any step failed, so a
# release is "run this and look at the exit code" instead of a checklist.
param(
  [string]$BuildDir = "build/msvc-x64",
  [switch]$Build,
  [switch]$WithSoak,
  [int]$SoakMinutes = 2,
  # Budget comes from size-budget.json (one source for check-all and size-report);
  # see that file's ledger before raising it - every raise needs a documented source.
  [int]$MaxBytes = 0,
  [int]$BasePort = 15000,
  [switch]$SkipMalformed,
  [switch]$SkipPosix
)
$ErrorActionPreference = "Continue"



# $repo has to exist before anything derives a path from it. It used to be defined below this block,
# so Join-Path received $null and the TEMP assignment silently never happened - the gate then ran with
# the system temp, which this host denies to child processes, and every stub step failed inside
# MSBuild with "Failed to run MSBuild command to get the value of VCTargetsPath".
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

# The host may restrict %TEMP% for child processes (observed: MSBuild cannot create its PostBuildEvent
# batch file, and cmake -S dies with MSB6003). Point the build at a directory inside the workspace so
# the gate does not depend on the system temp being writable.
$gateTmp = Join-Path $repo "build\tmp"
New-Item -ItemType Directory -Force -Path $gateTmp | Out-Null
$env:TEMP = $gateTmp
$env:TMP = $gateTmp

# MSBuild keeps worker nodes alive between invocations. A reused node carries the environment of
# whoever started it, including TEMP, so a node started from another shell writes to a temp path this
# host denies. Disabling reuse keeps the gate deterministic.
$env:MSBUILDDISABLENODEREUSE = "1"

# Same class of restriction, different symptom: sliver keeps its state (and its sqlite database) under the
# user profile, and a host that denies writes there makes the database tests fail with "attempt to write a
# readonly database" - which reads like a code defect and is not one. Point the state root at the workspace.
$env:SLIVER_ROOT_DIR = Join-Path $repo "build\sliver-root"
New-Item -ItemType Directory -Force -Path $env:SLIVER_ROOT_DIR | Out-Null
$failures = New-Object System.Collections.Generic.List[string]

function Test-PortBusy([int]$port, [string]$proto) {
  try {
    if ($proto -eq "udp") {
      return [bool](Get-NetUDPEndpoint -LocalPort $port -ErrorAction SilentlyContinue)
    }
    return [bool](Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
  } catch {
    return $false
  }
}

function Assert-PortFree([int]$port, [string]$proto) {
  # A port already in use makes the stub fail in a confusing way ("session init query
  # failed"), which reads like a product bug. The previous step's helper is stopped just
  # before this runs, but the socket takes a moment to disappear - that gap is the most
  # plausible cause of the one dns-stub-selftest failure seen inside a full gate run, so
  # wait for the port instead of only warning about it.
  $waited = 0
  while ((Test-PortBusy $port $proto) -and $waited -lt 5000) {
    Start-Sleep -Milliseconds 250
    $waited += 250
  }
  if (Test-PortBusy $port $proto) {
    Write-Host ("WARN: port {0}/{1} is still in use after {2} ms" -f $port, $proto, $waited) -ForegroundColor Yellow
  } elseif ($waited -gt 0) {
    Write-Host ("port {0}/{1} freed after {2} ms" -f $port, $proto, $waited) -ForegroundColor DarkGray
  }
}

function Save-FailureArtifacts([string]$name) {
  # A red gate is only useful if it explains itself. Copy whatever the step left behind into
  # build/fail-<step>/ so the next person (or the next run of this script) can read the
  # implant/server logs instead of re-running the step and hoping it fails again.
  $slug = ($name -replace "[^A-Za-z0-9]+", "-").Trim("-")
  $dest = Join-Path $repo ("build\fail-" + $slug)
  Remove-Item -Recurse -Force $dest -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path $dest | Out-Null
  $patterns = @("*.log", "*.err", "*.out", "imp.err", "imp.out", "srv.log", "transcript.txt")
  $copied = 0
  foreach ($dir in @("build", "build\stub-implant", "build\live-smoke\_shared\root\logs")) {
    if (-not (Test-Path $dir)) { continue }
    foreach ($pattern in $patterns) {
      Get-ChildItem -Path $dir -Filter $pattern -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddMinutes(-30) } |
        ForEach-Object {
          try {
            Copy-Item -Path $_.FullName -Destination $dest -Force -ErrorAction Stop
            $copied++
          } catch { }
        }
    }
  }
  # One file that says exactly which step failed and when, even if nothing else was copied.
  $summary = "step : $name`r`nexit : $LASTEXITCODE`r`ntime : $(Get-Date -Format o)`r`nfiles: $copied`r`n"
  Set-Content -Path (Join-Path $dest "FAILED.txt") -Value $summary -Encoding UTF8
  Write-Host ("artifacts: {0} ({1} file(s))" -f $dest, $copied) -ForegroundColor Yellow
}

function Step([string]$name, [scriptblock]$body) {
  # Every stub starts its own listener; a leftover helper from the previous step is the
  # usual reason for "port already in use" / "session init query failed" noise.
  Get-Process sliver-server, gzipfix, mockdns, mtls-testserver -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 500
  Write-Host ""
  Write-Host "=== $name ===" -ForegroundColor Cyan
  & $body
  if ($LASTEXITCODE -ne 0) {
    Write-Host "FAILED: $name (exit $LASTEXITCODE)" -ForegroundColor Red
    Save-FailureArtifacts $name
    $script:failures.Add($name)
  } else {
    Write-Host "ok: $name" -ForegroundColor Green
  }
}

$env:GOPROXY = "off"
Get-Process sliver-server, gzipfix, mockdns, mtls-testserver -ErrorAction SilentlyContinue |
  Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

if ($Build) {
  Step "cmake build" { & cmake --build $BuildDir --config Release }
}

Step "ctest" { & ctest --test-dir $BuildDir -C Release }

Step "inject-config-selftest" {
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\inject-config-selftest.ps1 -Port ($BasePort + 1)
}

# The step above is the only end-to-end check of the TLS client, and it costs a full implant build
# plus a 150 s session window. The v0.33 SNI fix showed the gap that leaves: "do not send SNI for
# an IP literal" shipped without running any TLS test, and mbedtls refuses to verify a certificate
# when mbedtls_ssl_set_hostname() was never called at all (CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME),
# so every mTLS session to an IP - the normal case - died before the ClientHello. This step dials
# 127.0.0.1 with the implant that was just built and turns that class red in about 15 seconds.
Step "tls handshake (client dials an IP literal)" {
  # Build the target first: this tree is not rebuilt by every gate run, and a six-day-old
  # implant.exe would "pass" a test of code that is no longer in the working copy (that is how
  # the pre-451bcaa binary sat here unnoticed). The printed timestamp says what was tested.
  $cfg = Split-Path -Leaf $BuildDir
  & cmake --build $BuildDir --config Release --target implant 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Host "    building the implant target failed" -ForegroundColor Red
    $global:LASTEXITCODE = 1
    return
  }
  $exe = Join-Path $BuildDir "bin\implant.exe"
  if (Test-Path $exe) {
    Write-Host ("    testing {0} (built {1:o})" -f $exe, (Get-Item $exe).LastWriteTime)
  }
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\tls-selftest.ps1 -Config $cfg -Port ($BasePort + 40)
}

Assert-PortFree ($BasePort + 3) "tcp"
Step "http-stub-selftest" {
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\http-stub-selftest.ps1 -Port ($BasePort + 3) -ShellBurst
}

Assert-PortFree ($BasePort + 20) "udp"
Step "dns-stub-selftest" {
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\dns-stub-selftest.ps1 -Port ($BasePort + 20)
}
Assert-PortFree ($BasePort + 22) "udp"
Step "dns upstream missing-range repair" {
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\dns-stub-selftest.ps1 -Port ($BasePort + 24) -DropUpstreamBlock "0"
}
Step "dns block retry (drop 3)" {
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\dns-stub-selftest.ps1 -Port ($BasePort + 22) -DropBlock 3
}

Step "wasm extension path (register/list/call)" {
  # v0.24 W2: build the implant with SLIVER_ENABLE_WASM_EXT=ON and drive the real RPC path -
  # register the fixture, list it, call it, and assert the module output comes back.
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\inject-config-selftest.ps1 `
      -Port ($BasePort + 30) -WasmExt
}

Step "wasm extension runner (gated build)" {
  # v0.23 A3: the extension runner only exists when SLIVER_ENABLE_WASM_EXT is on, so the
  # default build never compiles it - and would never notice it breaking. Build the gated
  # variant here and run its test, which executes the 177-byte fixture module for real.
  $wasmDir = Join-Path $repo "build/msvc-wasm-gate"
  & cmake -S $repo -B $wasmDir -G "Visual Studio 17 2022" -A x64 `
      "-DSLIVER_ENABLE_WASM_EXT=ON" "-DSLIVER_CONFIG_JSON=$repo/config/dev.json" `
      -DIMPLANT_FORMAT=exe -DBUILD_TESTING=ON 2>&1 |
    Select-String -Pattern "capability gates" | ForEach-Object { Write-Host "    $($_.Line.Trim())" }
  if ($LASTEXITCODE -ne 0) {
    Write-Host "    cmake configure failed" -ForegroundColor Red
    $global:LASTEXITCODE = 1
    return
  }
  & cmake --build $wasmDir --config Release --target test_ext 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Host "    gated build failed" -ForegroundColor Red
    $global:LASTEXITCODE = 1
    return
  }
  $ctestOut = & ctest --test-dir $wasmDir -C Release -R ext_runner --output-on-failure 2>&1
  $ctestOut | Select-String -Pattern "passed|failed|ok |FAIL" | ForEach-Object { Write-Host "    $($_.Line.Trim())" }
  $global:LASTEXITCODE = $LASTEXITCODE
}

# Console strings must be ASCII: the terminal codepage is not ours, and a valid UTF-8 character arrives as
# mojibake ("鈥?", "路"). Three field reports in one week came from literals written through a GBK path; this
# step turns the fourth into a red gate instead of a bug report.

# Two field reports in a row were "implicit declaration of function X" on GCC 14, in files no default build here
# compiles (the transports are opt-in through the config). A compiler cannot complain about a translation unit it
# never received, so this check reads the source instead: a static helper called before any declaration.
Step "forward declarations (implicit decls)" {
  & wsl.exe -- bash -lc "cd /mnt/d/GOPATH/src/C2/sliver/implant-cpp && python3 tests/scripts/check-forward-decls.py --quiet"
}
Step "ascii guard (console literals)" {
  & wsl.exe -- bash -lc "cd /mnt/d/GOPATH/src/C2/sliver/implant-cpp && python3 tests/scripts/check-ascii.py --quiet"
}

# The manual lists the same channels the code defines. They drifted twice (an artifact size that was no longer
# produced, a combination declared impossible that MinGW supports), both caught by a human. The catalog is dumped
# with the Windows toolchain - the WSL one tries to download a toolchain this host cannot reach - and the compare
# itself is plain file reading, so it cannot fail for its own reasons.
Step "doc drift (channel table)" {
  $env:SLIVER_CATALOG_JSON = Join-Path $repo "build\catalog.json"
  Push-Location (Split-Path -Parent $repo)
  $env:GOFLAGS = "-mod=mod"
  $env:GOPROXY = "off"
  # Keep the output. Piping it to Out-Null made a failure here unreadable: the step reported only
  # "catalog dump failed", and the reason (a failed build, a locked output file, a cold module cache) was lost.
  $dumpOutput = & go test -count=1 -tags "go_sqlite,server" ./server/cppbuild -run TestDumpCatalog 2>&1
  $dumpCode = $LASTEXITCODE
  Pop-Location
  if ($dumpCode -eq 0) {
    & wsl.exe -- bash -lc "cd /mnt/d/GOPATH/src/C2/sliver/implant-cpp && python3 tests/scripts/check-doc-drift.py"
  } else {
    Write-Host "    catalog dump failed; cannot compare the manual with it"
    $dumpOutput | Where-Object { $_ -notmatch "Failed to write to log" } |
      Select-Object -Last 12 | ForEach-Object { Write-Host "      $($_ -replace '^\s+', '')" }
    $global:LASTEXITCODE = 1
  }
}


Step "rpc layering (no platform forks)" {
  # v0.28 W1: src/rpc/** must not fork on the operating system. The migration is finished, so
  # there is no allowlist any more - a new #if in the RPC layer fails the gate.
  & python tests/scripts/check-layering.py
}

Step "wasm ABI cross-runtime (wazero reference)" {
  # The C shim is only correct if the same module behaves identically on the reference
  # runtime (wazero, which is what the Go implant uses). That test lives in the sliver repo
  # as wasmabi, so run it from there - a drift in either shim turns one of the two red.
  $sliverRoot = Split-Path -Parent $repo
  Push-Location $sliverRoot
  $env:GOFLAGS = "-mod=mod"
  $env:GOPROXY = "off"
  & go test ./wasmabi/ 2>&1 |
    Select-String -Pattern "ok |FAIL" | ForEach-Object { Write-Host "    $($_.Line.Trim())" }
  $code = $LASTEXITCODE
  Pop-Location
  $global:LASTEXITCODE = $code
}

Step "Go implant templates (generate)" {
  # The C++ work never touches implant/sliver/*.go, which are templates. If they stop rendering
  # or compiling, only a `generate` run notices - and it would notice in the field. One
  # mTLS/windows/amd64 session implant is enough (~37 s); TestSliverExecutableWindows covers the
  # full matrix and takes hours.
  $sliverRoot = Split-Path -Parent $repo
  Push-Location $sliverRoot
  $env:GOFLAGS = "-mod=mod"
  $env:GOPROXY = "off"
  # -count=1: without it a cached failure is replayed, and the cause can be long gone - the gate must test the
# tree as it is now.
    # Provision the workspace state root before the generate test.
    #
    # A real server does this on first start; the gate cannot wait for one, and without it the test dies three
    # different ways - "Invalid ca type (mtls-implant): file does not exist" (certs.go calls Fatalf, so the
    # failure has no test name), "invalid compiler target" (no Go toolchain assets) and "failed to initialize
    # build cache ... Access is denied" (the cache lives under a read-only junction).
    #
    # The toolchain is linked per subdirectory rather than as a whole: the assets live under the user profile,
    # which this host denies for writes, so `go/cache` has to stay a real directory in the workspace.
    $stateRoot = $env:SLIVER_ROOT_DIR
    if ($stateRoot) {
      $toolchain = Join-Path $env:USERPROFILE ".sliver\go"
      $goDir = Join-Path $stateRoot "go"
      if ((Test-Path $toolchain) -and -not (Test-Path (Join-Path $goDir "bin"))) {
        New-Item -ItemType Directory -Force (Join-Path $goDir "cache") | Out-Null
        foreach ($sub in @("bin", "lib", "pkg", "src")) {
          $src = Join-Path $toolchain $sub
          if (Test-Path $src) {
            New-Item -ItemType Junction -Path (Join-Path $goDir $sub) -Target $src | Out-Null
          }
        }
        Write-Host "    provisioned Go toolchain links under $goDir"
      }
      Remove-Item -Recurse -Force (Join-Path $stateRoot "slivers") -ErrorAction SilentlyContinue
      & go test -count=1 -tags "server go_sqlite sliver_generate" ./server/certs -run TestProvisionGateRoot 2>&1 |
        Select-String -Pattern "ok |FAIL" | ForEach-Object { Write-Host "    $($_.Line.Trim())" }
    }

& go test -count=1 -tags "server go_sqlite sliver_generate" ./server/generate `
      -run TestGoImplantTemplatesRender -timeout 20m 2>&1 |
    Select-String -Pattern "ok |FAIL|PASS" | ForEach-Object { Write-Host "    $($_.Line.Trim())" }
  $code = $LASTEXITCODE
  Pop-Location
  $global:LASTEXITCODE = $code
}

Step "size gate" {
  if ($MaxBytes -le 0) {
    $MaxBytes = [int](Get-Content (Join-Path $PSScriptRoot "size-budget.json") -Raw | ConvertFrom-Json).default
  }
  $report = & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\size-report.ps1 2>&1
  $report | Select-String -Pattern "session :|beacon  :" | ForEach-Object { Write-Host $_.Line }
  $bad = $report | Select-String -Pattern "(\d{1,3}(,\d{3})*|\d+) bytes" | ForEach-Object {
    [int]([regex]::Match($_.Line, "([\d,]+) bytes").Groups[1].Value -replace ",", "")
  } | Where-Object { $_ -gt $MaxBytes }
  if ($bad) {
    Write-Host ("artifact larger than the {0} byte budget" -f $MaxBytes) -ForegroundColor Red
    $global:LASTEXITCODE = 1
  } else {
    $global:LASTEXITCODE = 0
  }
}

if (-not $SkipMalformed) {
  # Five broken HTTP responses in a row: each must be reported and must not dispatch a task.
  foreach ($mode in @("bad-chunked", "bad-status", "short-body", "garbage", "huge-header", "near-limit", "over-limit")) {
    Step "http-stub -Malformed $mode" {
      & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\http-stub-selftest.ps1 -Port ($BasePort + 30) -Malformed $mode
    }
  }
}

if (-not $SkipPosix) {
  $wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
  if ($null -eq $wsl) {
    Write-Host "skip: wsl.exe not available, POSIX/ASan builds not checked" -ForegroundColor Yellow
  } else {
    Step "posix ctest (wsl)" {
      & wsl.exe -- bash -lc "cmake -S /mnt/d/GOPATH/src/C2/sliver/implant-cpp -B ~/sliver-posix >/dev/null 2>&1 && cmake --build ~/sliver-posix -j8 >/dev/null 2>&1 && cd ~/sliver-posix && ctest"
    }
    Step "asan ctest (wsl)" {
      & wsl.exe -- bash -lc "cmake -S /mnt/d/GOPATH/src/C2/sliver/implant-cpp -B ~/sliver-asan >/dev/null 2>&1 && cmake --build ~/sliver-asan -j8 >/dev/null 2>&1 && cd ~/sliver-asan && ctest"
    }
    Step "posix -Werror build (wsl)" {
      & wsl.exe -- bash -lc "cmake -S /mnt/d/GOPATH/src/C2/sliver/implant-cpp -B /tmp/werr -DIMPLANT_WERROR=ON >/dev/null 2>&1 && cmake --build /tmp/werr -j8 >/dev/null 2>&1"
    }
  }
}

# Build-channel matrix: proves each toolchain still produces the right artifact kind. Runs the
# "quick" profile (one channel per host) so the gate stays affordable - the full matrix belongs to
# nightly.ps1. A missing tool is SKIP, not failure: a gate that fails because a developer lacks zig
# teaches people to ignore the gate.
Step "build-channel matrix (quick)" {
  & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\verify-build-matrix.ps1 -Profile quick
}

if ($WithSoak) {
  Step "soak (four channels)" {
    & powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\scripts\soak.ps1 -All -Minutes $SoakMinutes
  }
}

Pop-Location
Write-Host ""
if ($failures.Count -gt 0) {
  Write-Host ("CHECK-ALL FAILED: " + ($failures -join ", ")) -ForegroundColor Red
  exit 1
}
Write-Host "CHECK-ALL PASSED" -ForegroundColor Green
exit 0
