#!/usr/bin/env python3
"""check-layering.py - src/rpc/** must not fork on the operating system (v0.28 W1).

The rule (docs/refactor/62-plan-v0.28.md 11.4): a file under src/rpc/ decides *what* to decode and
*what* to reply; *how* a command works belongs to src/platform/<os>/. So a platform conditional in
src/rpc/** is a layering violation, not a style preference.

Migration mode: the known violations are listed in layering-allowlist.txt as
`path:function`. Every migration step removes entries; when the file is empty the check runs
as a normal gate step and the allowlist should be deleted.

Exit code: 0 when nothing outside the allowlist is found, 1 otherwise.
"""

import io
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RPC_DIR = os.path.join(ROOT, "src", "rpc")
ALLOW = os.path.join(os.path.dirname(__file__), "layering-allowlist.txt")

IF_RE = re.compile(r"^\s*#\s*(if|ifdef|elif).*_WIN32")


def host_function(lines, idx):
    name = "<file scope>"
    for i in range(idx, -1, -1):
        m = re.match(r"^(?:static\s+)?int\s+(\w+)\s*\(", lines[i])
        if m:
            return m.group(1)
    return name


def main():
    list_all = "--list-all" in sys.argv
    allow = set()
    if os.path.exists(ALLOW):
        for line in io.open(ALLOW, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#"):
                allow.add(line)

    violations = []
    for dirpath, _dirnames, filenames in os.walk(RPC_DIR):
        for fn in sorted(filenames):
            if not fn.endswith(".c"):
                continue
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, ROOT).replace("\\", "/")
            lines = io.open(path, encoding="utf-8", errors="replace").read().split("\n")
            for i, line in enumerate(lines):
                if IF_RE.match(line):
                    violations.append((rel, i + 1, host_function(lines, i)))

    # allowlist keys are "path:line" - the function name is context, not identity, so renaming a
    # function does not silently invalidate the migration list.
    # key on the hosting function, not the line: line numbers shift on every unrelated edit and a
    # migration list that rots after each commit is worse than none.
    unknown = [v for v in violations if "%s:%s" % (v[0], v[2]) not in allow]
    stale = [a for a in allow if a not in {"%s:%s" % (v[0], v[2]) for v in violations}]

    if list_all:
        # machine-readable, one "path:function" per line - used to regenerate the allowlist from
        # the current facts instead of from whatever happens to be disallowed right now
        for rel, line, fn in violations:
            print("%s:%s" % (rel, fn))
        return 0

    print("layering check: %d platform conditional(s) under src/rpc" % len(violations))
    if unknown:
        print("\nNOT ALLOWED (move the logic into src/platform/<os>/):")
        for rel, line, fn in unknown:
            print("  %s:%d  in %s" % (rel, line, fn))
    if stale:
        print("\nSTALE allowlist entries (delete these lines):")
        for entry in stale:
            print("  %s" % entry)
    if not unknown and not stale:
        if allow:
            print("ok: nothing outside the allowlist, no stale entries")
        else:
            print("ok: no platform conditionals in src/rpc (no allowlist in use)")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
