#!/usr/bin/env bash
# Reproducibility check for the Linux-host channels: build the same configuration twice in separate
# directories and compare SHA-256. Mirrors tests/scripts/verify-reproducible.ps1 for the WSL side.
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
OUT="${1:-$SRC/build/repro-linux}"
rm -rf "$OUT"; mkdir -p "$OUT"

run() {
  local name="$1"; shift
  local a="$OUT/$name-a" b="$OUT/$name-b"
  for d in "$a" "$b"; do
    cmake -S "$SRC" -B "$d" -G Ninja -DBUILD_TESTING=OFF "$@" >"$OUT/$name.$$.log" 2>&1 || {
      echo "$name: configure failed"; tail -n 6 "$OUT/$name.$$.log"; continue 2; }
    cmake --build "$d" >>"$OUT/$name.$$.log" 2>&1 || {
      echo "$name: build failed"; tail -n 6 "$OUT/$name.$$.log"; continue 2; }
  done
  local fa fb
  for f in "$a/bin/implant" "$a/bin/implant.exe"; do [ -f "$f" ] && fa="$f"; done
  for f in "$b/bin/implant" "$b/bin/implant.exe"; do [ -f "$f" ] && fb="$f"; done
  if [ -z "${fa:-}" ] || [ -z "${fb:-}" ]; then echo "$name: artifact missing"; return; fi
  local ha hb
  ha=$(sha256sum "$fa" | cut -d' ' -f1)
  hb=$(sha256sum "$fb" | cut -d' ' -f1)
  if [ "$ha" = "$hb" ]; then
    printf '%-12s REPRODUCIBLE  %s bytes  %s\n' "$name" "$(stat -c%s "$fa")" "${ha:0:16}"
  else
    printf '%-12s DIFFERS       %s vs %s bytes\n' "$name" "$(stat -c%s "$fa")" "$(stat -c%s "$fb")"
    cmp -l "$fa" "$fb" | head -3
  fi
}

run gcc-x64
run mingw-x64 -DCMAKE_TOOLCHAIN_FILE="$SRC/cmake/toolchains/linux-mingw-w64.cmake" -DSLIVER_TARGET_ARCH=amd64
run aarch64   -DCMAKE_TOOLCHAIN_FILE="$SRC/cmake/toolchains/linux-aarch64-cross.cmake"
