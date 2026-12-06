#!/usr/bin/env bash
# Inventory of the xwin SDK layout, so the toolchain file matches reality instead of the docs.
X="${XWIN_ROOT:-$HOME/xwin}"
echo "xwin root: $X"
[ -d "$X" ] || { echo "missing"; exit 1; }
echo "--- top level ---"
ls "$X" | head -10
for d in crt sdk; do
  if [ -d "$X/$d" ]; then
    echo "--- $d ---"
    ls "$X/$d" | head -5
  fi
done
echo "--- stdio.h ---"
find "$X" -name 'stdio.h' 2>/dev/null | head -3
echo "--- msvcrt / libcmt ---"
find "$X" -name 'msvcrt.lib' -o -name 'libcmt.lib' 2>/dev/null | head -4
echo "--- kernel32.lib ---"
find "$X" -name 'kernel32.lib' 2>/dev/null | head -3
