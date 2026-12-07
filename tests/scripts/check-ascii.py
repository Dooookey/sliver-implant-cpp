#!/usr/bin/env python3
"""check-ascii.py - fail if a console-bound string literal contains non-ASCII.

Why this exists: three times in one week a non-ASCII character was written into source that ends up on the
operator's console, and every time it surfaced as a field complaint ("鈥?", "路") rather than as a build
error. The terminal is usually a Chinese Windows console on codepage 936; the byte is valid UTF-8 in the
source and turns to mojibake on the way out. Comments and documentation are fine - only literals matter.

Scope, deliberately narrow so it does not become noise:
  * Go: string literals in the packages whose strings are printed by the client.
  * C: string literals in the implant sources (log and message strings).

Usage:
  python3 check-ascii.py [--list] [--quiet]
Exit code 1 when a literal contains non-ASCII, 0 otherwise.
"""

import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
IMPLANT = os.path.dirname(os.path.dirname(HERE))          # implant-cpp
SLIVER = os.path.dirname(IMPLANT)                          # sliver

# Files (globs relative to the two repos) whose strings reach a terminal.
GO_DIRS = [os.path.join(SLIVER, "server", "cppbuild"),
           os.path.join(SLIVER, "client", "command", "cppgen")]
C_DIRS = [os.path.join(IMPLANT, "src")]

ALLOWLIST = os.path.join(HERE, "ascii-allowlist.txt")


def load_allowlist():
    """Entries are "relative/path:line" - a reviewer had to justify each one."""
    allowed = set()
    if os.path.exists(ALLOWLIST):
        for line in io.open(ALLOWLIST, encoding="utf-8"):
            entry = line.strip()
            if entry and not entry.startswith("#"):
                allowed.add(entry)
    return allowed


def scan(path):
    """Yield (line_number, literal) for every double-quoted literal in the file.

    A small state machine rather than a regex: `//` appears inside strings all the time here
    ("mtls://172.30.224.1:8888"), and stripping comments naively would hide violations after it.
    """
    text = io.open(path, encoding="utf-8", errors="replace").read()
    line = 1
    i = 0
    n = len(text)
    state = "code"      # code | line_comment | block_comment | string | char
    buf = []
    start_line = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if ch == "\n":
            line += 1

        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line_comment"
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "block_comment"
                i += 2
                continue
            if ch == '"':
                state = "string"
                buf = []
                start_line = line
                i += 1
                continue
            if ch == "'":
                state = "char"
                i += 1
                continue
            i += 1
            continue

        if state == "line_comment":
            if ch == "\n":
                state = "code"
            i += 1
            continue

        if state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"
                i += 2
                continue
            i += 1
            continue

        if state == "char":
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                state = "code"
            i += 1
            continue

        if state == "string":
            if ch == "\\":
                buf.append(text[i:i + 2])
                i += 2
                continue
            if ch == '"':
                yield start_line, "".join(buf)
                state = "code"
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue


def iter_sources():
    for root in GO_DIRS:
        if not os.path.isdir(root):
            continue
        for name in sorted(os.listdir(root)):
            if name.endswith(".go") and not name.endswith("_test.go"):
                yield os.path.join(root, name)
    for root in C_DIRS:
        if not os.path.isdir(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            for name in sorted(files):
                if name.endswith((".c", ".h")):
                    yield os.path.join(dirpath, name)


def main():
    quiet = "--quiet" in sys.argv
    allow = load_allowlist()
    findings = []
    scanned = 0

    for path in iter_sources():
        scanned += 1
        rel = os.path.relpath(path, SLIVER).replace("\\", "/")
        for line_no, literal in scan(path):
            if all(ord(c) < 128 for c in literal):
                continue
            key = "%s:%d" % (rel, line_no)
            if key in allow:
                continue
            findings.append((key, literal))

    if "--list" in sys.argv or findings:
        print("scanned %d file(s)" % scanned)
    for key, literal in findings:
        sample = literal.encode("unicode_escape").decode("ascii")[:100]
        print("NON-ASCII LITERAL  %s  %s" % (key, sample))

    if findings:
        print("\n%d non-ASCII string literal(s). Console output must be ASCII: the terminal codepage is not"
              " ours, and a valid UTF-8 character becomes mojibake there." % len(findings))
        print("If a literal genuinely must carry non-ASCII, add its path:line to %s with a reason."
              % os.path.relpath(ALLOWLIST, SLIVER))
        return 1

    if not quiet:
        print("ok: %d file(s) scanned, every console-bound literal is ASCII" % scanned)
    return 0


if __name__ == "__main__":
    sys.exit(main())
