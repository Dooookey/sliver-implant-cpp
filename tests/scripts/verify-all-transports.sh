# verify-all-transports.sh - build with every transport enabled.\n#\n# The two field defects (channel_http.c, http_session.c) lived in files that no default build includes: the\n# config turns transports on individually, and everything here defaulted to mtls. Compiling them is the only way\n# the compiler can judge them.\n#\n# Usage: bash tests/scripts/verify-all-transports.sh   (needs the Linux MinGW toolchain)\n#!/usr/bin/env bash
# Compile every transport, not just mtls: the two field defects (channel_http.c, http_session.c) lived in files no
# default build here included. A config JSON with all features on puts them in front of GCC.
set -u
SRC=/mnt/d/GOPATH/src/C2/sliver/implant-cpp
DIR=/tmp/feat-probe
CFG=/tmp/feat-config.json
cat > "$CFG" <<'JSON'
{"name":"probe","build_id":"probe","strategy":"session","beacon":false,
 "features":{"mtls":true,"http":true,"dns":true,"wg":true,"pivot":true},
 "c2":[{"url":"http://127.0.0.1:8888"}],
 "limits":{},"secrets":{}}
JSON

rm -rf "$DIR"
if ! cmake -S "$SRC" -B "$DIR" -G Ninja \
      -DCMAKE_TOOLCHAIN_FILE="$SRC/cmake/toolchains/linux-mingw-w64.cmake" \
      -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
      -DSLIVER_CONFIG_JSON="$CFG" >/tmp/feat-cfg.log 2>&1; then
  echo "configure FAILED"; tail -12 /tmp/feat-cfg.log; exit 1
fi
grep -E "sliver transports:" /tmp/feat-cfg.log | head -1

if cmake --build "$DIR" >/tmp/feat-build.log 2>&1; then
  echo "build ok: $(stat -c%s "$DIR/bin/implant.exe" 2>/dev/null) bytes"
else
  echo "build FAILED"
  grep -E "error:|FAILED:" /tmp/feat-build.log | head -10
  exit 1
fi

# Prove the files were actually part of this build, not silently dropped again.
for f in http_session channel_http channel_dns channel_wg; do
  n=$(grep -c "src/transport/$f.c.obj" /tmp/feat-build.log || true)
  printf '  %-14s compiled: %s\n' "$f" "$([ "$n" -gt 0 ] && echo yes || echo NO)"
done
