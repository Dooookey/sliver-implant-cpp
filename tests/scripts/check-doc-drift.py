#!/usr/bin/env python3
"""check-doc-drift.py - the channel table in the manual must match the catalog in the code.

Two kinds of drift already happened: the manual quoted an artifact size the build no longer produced, and it
called a combination impossible that MinGW supports. Both were found by a human reading carefully, which is not
a strategy.

The catalog is dumped by the gate (a Go test writes JSON) and handed in with --catalog; this script only compares
two files. It deliberately does not run `go` itself: on this host the WSL Go tries to download a toolchain that
is not reachable, and a check that fails for its own reasons teaches people to ignore it.

What is compared: the set of targets (os/arch) named in 75-build-matrix.md against the catalog's targets.
Toolchain names are not compared as prose - each side spells them differently ("MSVC(VS generator)",
"clang-cl + xwin"), and a check that trips on wording gets switched off within a week.

Usage: python3 check-doc-drift.py [--catalog PATH] [--quiet]
Exit 1 when the two disagree, naming what is missing on each side.
"""

import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
IMPLANT = os.path.dirname(os.path.dirname(HERE))
SLIVER = os.path.dirname(IMPLANT)
DOC = os.path.join(SLIVER, "docs", "refactor", "75-build-matrix.md")
DEFAULT_CATALOG = os.path.join(IMPLANT, "build", "catalog.json")

TARGET_RE = re.compile(r"\b(windows|linux)/(amd64|386|arm64)\b")


def arg_value(flag):
    if flag in sys.argv:
        idx = sys.argv.index(flag)
        if idx + 1 < len(sys.argv):
            return sys.argv[idx + 1]
    return None


def main():
    quiet = "--quiet" in sys.argv
    catalog_path = arg_value("--catalog") or DEFAULT_CATALOG

    if not os.path.exists(catalog_path):
        print("catalog not found: %s" % catalog_path)
        print("the gate produces it first (go test -run TestDumpCatalog); run that, or pass --catalog")
        return 1
    try:
        rows = json.load(io.open(catalog_path, encoding="utf-8"))["rows"]
    except Exception as exc:                                   # noqa: BLE001 - report and fail
        print("cannot parse %s: %s" % (catalog_path, exc))
        return 1

    code_targets = set(row["target"] for row in rows)
    text = io.open(DOC, encoding="utf-8").read()
    doc_targets = set("%s/%s" % (m.group(1), m.group(2)) for m in TARGET_RE.finditer(text))

    missing_in_doc = sorted(code_targets - doc_targets)
    missing_in_code = sorted(doc_targets - code_targets)

    if missing_in_doc or missing_in_code:
        print("documentation drift between the catalog and docs/refactor/75-build-matrix.md")
        for target in missing_in_doc:
            print("  catalog has %-16s but the manual never mentions it" % target)
        for target in missing_in_code:
            print("  manual mentions %-13s but the catalog has no row for it" % target)
        print("\nAdd the row to the manual, or add the channel to server/cppbuild/target.go - both, if the")
        print("channel is real. The catalog currently has %d rows." % len(rows))
        return 1

    if not quiet:
        print("ok: %d catalog rows, %d targets, the manual matches" % (len(rows), len(code_targets)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
