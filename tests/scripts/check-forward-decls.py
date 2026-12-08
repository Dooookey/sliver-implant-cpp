#!/usr/bin/env python3
"""check-forward-decls.py - find static functions called before they are declared.

Two rounds of the same defect came back from the field, both on a GCC 14 toolchain:

    channel_http.c: implicit declaration of function 'http_session_send_inner'
    http_session.c: implicit declaration of function 'session_flush_locked'

Each was a static helper used by an earlier function with no prototype in between. GCC 13 warns, GCC 14 errors,
and the files involved were never compiled here because our builds default to the mtls transport only - so the
compiler could not tell us either.

This check does not need a compiler, a config, or the file to be reachable from any build: it reads the source and
reports a call that appears before the only declaration is the definition. That is the property GCC 14 rejects.

Usage: python3 check-forward-decls.py [--quiet]
Exit 1 when it finds a call before any declaration.
"""

import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
IMPLANT = os.path.dirname(os.path.dirname(HERE))
SRC = os.path.join(IMPLANT, "src")

# A top-level definition starts at column 0 with "static" and ends with "(" - functions only, and only the ones
# with internal linkage, which is what the implicit-declaration rule bites on here.
DEF_RE = re.compile(r"^static\s+[A-Za-z_][\w \t\*]*?\b(\w+)\s*\(", re.M)
# A prototype is the same shape but ends in ");"
PROTO_RE = re.compile(r"^static\s+[A-Za-z_][\w \t\*]*?\b(\w+)\s*\([^;{]*\)\s*;", re.M)


def scan_file(path):
    text = io.open(path, encoding="utf-8", errors="replace").read()
    # Ignore preprocessor lines: they carry no calls worth judging and often contain parentheses.
    # Strip comments before looking for calls. A mention like "ext_fd() treats kind 0 as unused" inside a block
    # comment is not a call, and treating it as one produced a prototype that had to be reverted.
    without_blocks = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    lines = ["" if line.lstrip().startswith("#") else line for line in without_blocks.split("\n")]
    lines = [re.sub(r"//.*$", "", line) for line in lines]
    clean = "\n".join(lines)

    definitions = {}
    for match in DEF_RE.finditer(clean):
        name = match.group(1)
        # Keep the first definition position per name (a name is defined once in valid C).
        definitions.setdefault(name, clean.count("\n", 0, match.start()) + 1)

    prototypes = {}
    for match in PROTO_RE.finditer(clean):
        prototypes.setdefault(match.group(1), clean.count("\n", 0, match.start()) + 1)

    problems = []
    for name, def_line in definitions.items():
        proto_line = prototypes.get(name)
        # Look for the first call: name followed by "(" that is not the definition site itself.
        call_re = re.compile(r"\b%s\s*\(" % re.escape(name))
        first_call = None
        for match in call_re.finditer(clean):
            line = clean.count("\n", 0, match.start()) + 1
            if line == def_line:
                continue
            if match.group(0).startswith("static"):
                continue
            first_call = line
            break
        if first_call is None or first_call > def_line:
            continue
        if proto_line is not None and proto_line < first_call:
            continue
        problems.append((first_call, def_line, name))
    return problems


def main():
    quiet = "--quiet" in sys.argv
    findings = []
    scanned = 0
    for dirpath, _dirs, files in os.walk(SRC):
        for name in sorted(files):
            if not name.endswith((".c", ".h")):
                continue
            path = os.path.join(dirpath, name)
            scanned += 1
            for call_line, def_line, func in scan_file(path):
                rel = os.path.relpath(path, IMPLANT).replace("\\", "/")
                findings.append((rel, call_line, def_line, func))

    if findings:
        print("static function called before any declaration (GCC 14 rejects this as an error):")
        for rel, call_line, def_line, func in sorted(findings):
            print("  %-42s %-28s call line %-5d definition line %d" % (rel, func, call_line, def_line))
        print("\nAdd a prototype above the first call - the same fix as channel_http.c and http_session.c.")
        print("%d file(s) scanned." % scanned)
        return 1

    if not quiet:
        print("ok: %d file(s) scanned, no call before declaration" % scanned)
    return 0


if __name__ == "__main__":
    sys.exit(main())
