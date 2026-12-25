#!/bin/bash
# Live UDP test for the C WireGuard device cookie flow (P-C1): the stub answers the first
# initiation with a cookie reply (type 3); the device must decrypt it, resend with MAC2 and
# only then get the handshake response.
# Usage: run_wg_device_cookie_test.sh [WSL_BUILD_DIR] [PORT] [STUB_BIN]
set -e
BUILD=${1:-/tmp/wasm-c}
PORT=${2:-45679}
STUB_BIN=${3:-/mnt/d/GOPATH/src/C2/sliver/implant-cpp/build/tmp/wgstub_linux}

chmod +x "$STUB_BIN" 2>/dev/null || true
"$STUB_BIN" -listen 127.0.0.1:$PORT -cookie > /tmp/wgstub-cookie.log 2>&1 &
STUB=$!
sleep 1

set +e
"$BUILD/bin/test_wg_device" $PORT
RC=$?
set -e
kill $STUB 2>/dev/null || true
wait $STUB 2>/dev/null || true
echo "--- stub log ---"
head -20 /tmp/wgstub-cookie.log || true
if grep -q "cookie reply sent" /tmp/wgstub-cookie.log && grep -q "MAC2 valid" /tmp/wgstub-cookie.log; then
  echo "cookie flow observed (cookie reply -> MAC2 -> handshake response)"
else
  echo "cookie flow NOT observed"
  RC=1
fi
exit $RC
