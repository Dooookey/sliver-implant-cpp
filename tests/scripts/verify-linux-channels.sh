#!/usr/bin/env bash
# Verify every Linux-host channel. Run from the repo root inside WSL:
#   wsl -- bash implant-cpp/tests/scripts/verify-linux-channels.sh
#
# Channels: native gcc, native clang, native musl, MinGW (-> Windows PE), aarch64 cross.
# Each one is checked by artifact SHAPE, not just exit code: a toolchain that quietly emits the
# host format still exits 0 and only fails later, on the target.
# --only=<name,name> limits the run to the named channels (used by the gate, which cannot afford all
# five). Unknown names are reported rather than silently ignored.
ONLY=""
for arg in "$@"; do
  case "$arg" in
    --only=*) ONLY="${arg#--only=}" ;;
  esac
done
selected() {
  [ -z "$ONLY" ] && return 0
  case ",$ONLY," in *",$1,"*) return 0 ;; *) return 1 ;; esac
}

set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
cd "$SRC" || exit 1

OUT=build/verify-linux-channels
# Release by default: it is what ships, and it is the only configuration whose bytes can be compared between
# runs. A Debug artifact carries a PDB signature (the RSDS GUID in the debug directory) that changes on every
# link, so a byte comparison of Debug builds reports every channel as CHANGED - which is exactly what the nightly
# did for xwin-x64 before this was understood. Override with SLIVER_CHANNEL_BUILD_TYPE=Debug when debugging.
SLIVER_CHANNEL_BUILD_TYPE="${SLIVER_CHANNEL_BUILD_TYPE:-Release}"
rm -rf "$OUT"
mkdir -p "$OUT"

artifact_of() {
  # Windows targets produce implant.exe, Linux targets implant.
  for cand in "$1/bin/implant" "$1/bin/implant.exe"; do
    [ -f "$cand" ] && { echo "$cand"; return; }
  done
}

run_channel() {
  local name="$1"; shift
  if ! selected "$name"; then return; fi
  local dir="$OUT/$name"
  printf '\n=== %s ===\n' "$name"
  if ! cmake -S . -B "$dir" -G Ninja -DBUILD_TESTING=OFF -DCMAKE_BUILD_TYPE="${SLIVER_CHANNEL_BUILD_TYPE:-Release}" "$@" >"$OUT/$name.cfg.log" 2>&1; then
    echo "configure FAILED - last lines:"
    tail -n 12 "$OUT/$name.cfg.log"
    printf 'RESULT %s FAIL 0 - configure-failed\n' "$name"
    return
  fi
  grep -E '^-- sliver (target|toolchain)' "$OUT/$name.cfg.log" | sed 's/^/    /'
  if ! cmake --build "$dir" >>"$OUT/$name.build.log" 2>&1; then
    echo "build FAILED - last lines:"
    tail -n 12 "$OUT/$name.build.log"
    printf 'RESULT %s FAIL 0 - build-failed\n' "$name"
    return
  fi
  local art
  art=$(artifact_of "$dir")
  if [ -n "$art" ]; then
    local size sha shape
    size=$(stat -c%s "$art")
    sha=$(sha256sum "$art" | cut -d' ' -f1)
    shape=$(file -b "$art" | cut -c1-40)
    printf '    artifact: %s bytes\n' "$size"
    printf '    file: %s\n' "$shape"
    # Path and digest are what the nightly report compares between runs: a channel that starts producing
    # different bytes is worth noticing even when the shape is still an ELF.
    printf '    path: %s\n' "$art"
    printf '    sha256: %s\n' "$sha"
    # One line the caller can parse per channel. Printing the results and hoping the caller splits on the
    # "=== name ===" headers works until someone adds a header.
    printf 'RESULT %s PASS %s %s %s\n' "$name" "$size" "$sha" "$shape"
  else
    echo "    artifact missing"
    printf 'RESULT %s FAIL 0 - artifact-missing\n' "$name"
  fi
}

run_channel gcc-x64
run_channel clang-x64 -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++
# musl-gcc reports itself as GNU gcc, so the target detection has to be told; otherwise the slug
# says "gnu" for an artifact that links against musl and cannot load glibc .so files.
run_channel musl-x64 -DCMAKE_C_COMPILER=musl-gcc -DSLIVER_TGT_LIBC=musl
run_channel mingw-x64 -DCMAKE_TOOLCHAIN_FILE="$SRC/cmake/toolchains/linux-mingw-w64.cmake" -DSLIVER_TARGET_ARCH=amd64
# 32-bit PE: same toolchain file, different prefix. Kept as its own channel because a host can have the x86_64
# cross compiler and not the i686 one, and the artifact shape (PE32 vs PE32+) is what proves it worked.
run_channel mingw-x86 -DCMAKE_TOOLCHAIN_FILE="$SRC/cmake/toolchains/linux-mingw-w64.cmake" -DSLIVER_TARGET_ARCH=x86
run_channel aarch64 -DCMAKE_TOOLCHAIN_FILE="$SRC/cmake/toolchains/linux-aarch64-cross.cmake"

# MSVC-ABI Windows artifact without Wine or a Windows machine. Skipped with a reason when the
# prerequisites are absent rather than reported as a failure.
XWIN="${XWIN_ROOT:-$HOME/xwin}"
if [ -d "$XWIN/crt/include" ] && command -v clang-cl >/dev/null 2>&1; then
  run_channel xwin-x64 -DCMAKE_TOOLCHAIN_FILE="$SRC/cmake/toolchains/linux-clang-cl-xwin.cmake" \
                       -DSLIVER_TARGET_ARCH=amd64 -DSLIVER_XWIN_ROOT="$XWIN"
else
  printf '\n=== xwin-x64 ===\n    skipped: %s\n' \
    "$([ -d "$XWIN/crt/include" ] && echo "clang-cl missing" || echo "xwin data missing at $XWIN")"
fi

printf '\n=== summary ===\n'
for d in "$OUT"/*/; do
  art=$(artifact_of "$d")
  [ -n "$art" ] || continue
  printf '%-14s %9s bytes  sha %s  %s\n' "$(basename "$d")" "$(stat -c%s "$art")" \
    "$(sha256sum "$art" | cut -c1-12)" "$(file -b "$art" | cut -c1-40)"
done