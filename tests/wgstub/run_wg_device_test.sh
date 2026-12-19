#!/bin/bash
# Live UDP test for the C WireGuard device (stage C part 1) against the Go responder stub.
# The stub is built on Windows for linux/amd64 (WSL's Go is older than go.mod's toolchain):
#   $env:GOOS='linux'; $env:GOARCH='amd64'; D:\Go\bin\go.exe build -mod=vendor ^
#       -o implant-cpp/build/tmp/wgstub_linux ./implant-cpp/tests/wgstub
# Usage: run_wg_device_test.sh [WSL_BUILD_DIR] [PORT] [STUB_BIN]
set -e
BUILD=${1:-/tmp/wasm-c}
PORT=${2:-45678}
STUB_BIN=${3:-/mnt/d/GOPATH/src/C2/sliver/implant-cpp/build/tmp/wgstub_linux}

chmod +x "$STUB_BIN" 2>/dev/null || true
"$STUB_BIN" -listen 127.0.0.1:$PORT > /tmp/wgstub.log 2>&1 &
STUB=$!
sleep 1

set +e
"$BUILD/bin/test_wg_device" $PORT
RC=$?
set -e
kill $STUB 2>/dev/null || true
wait $STUB 2>/dev/null || true
echo "--- stub log ---"
head -20 /tmp/wgstub.log
exit $RC
