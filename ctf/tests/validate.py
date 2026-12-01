#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Structure check for every challenge.yml: required fields, flag format,
# and that each listed file exists. Complements verify.py (which re-solves).
import glob
import os
import re
import sys

import yaml

CH = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "challenges"))
FLAG = re.compile(r"^FLAG\{[ -~]+\}$")
REQUIRED = ("name", "author", "category", "description", "value", "flags", "files")


def main():
    errs = 0
    total = 0
    for yml in sorted(glob.glob(os.path.join(CH, "*", "*", "challenge.yml"))):
        rel = os.path.relpath(yml, CH)
        d = os.path.dirname(yml)
        with open(yml) as f:
            y = yaml.safe_load(f)
        for k in REQUIRED:
            if not y.get(k):
                print("  [FAIL] %s: missing '%s'" % (rel, k)); errs += 1
        for fl in y.get("flags", []):
            if not FLAG.match(fl):
                print("  [FAIL] %s: bad flag %r" % (rel, fl)); errs += 1
        # YAML reads an unquoted tag such as 802.11 as a number; CTFd rejects
        # non-string tags with HTTP 400, so every tag must be a string.
        for tag in y.get("tags", []):
            if not isinstance(tag, str):
                print("  [FAIL] %s: tag %r is not a string (quote it)" % (rel, tag)); errs += 1
        for rf in y.get("files", []):
            if not os.path.exists(os.path.join(d, rf)):
                print("  [FAIL] %s: missing file %s" % (rel, rf)); errs += 1
        if "_template" not in rel:
            total += int(y.get("value", 0))
        print("  [ ok ] %s  (%s pt)" % (rel, y.get("value")))
    print("\ntotal points (excluding _template): %d" % total)
    print("%s" % ("all challenge.yml valid" if errs == 0 else "%d problem(s)" % errs))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
