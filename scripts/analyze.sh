#!/usr/bin/env bash
# Run the cppcheck static analyzer. Free, cross-platform, no build needed.
#
#   ./scripts/analyze.sh            # scan the production library (should be clean)
#   ./scripts/analyze.sh --demo     # scan the hands-on demo (shows findings to fix)
#   ./scripts/analyze.sh --more     # second exercise: many kinds of findings
#   ./scripts/analyze.sh <path...>  # scan specific files/dirs
#
# Install cppcheck first (see examples/analyze_demo/README.md):
#   Linux: sudo apt install cppcheck   macOS: brew install cppcheck
#   Windows: winget install Cppcheck.Cppcheck   (or the installer from cppcheck.sourceforge.io)
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v cppcheck >/dev/null 2>&1; then
  echo "cppcheck not found. Install it (see examples/analyze_demo/README.md) and retry." >&2
  exit 1
fi
echo "cppcheck $(cppcheck --version | awk '{print $2}')"

COMMON=(--suppressions-list=.cppcheck-suppressions --inline-suppr --error-exitcode=1)

if [ "${1:-}" = "--demo" ]; then
  # Learning mode: rich checks on the deliberately-flawed demo. Non-zero exit
  # is expected until you fix it; that is the exercise.
  exec cppcheck --enable=warning,style,performance,portability \
    --language=c --std=c11 "${COMMON[@]}" examples/analyze_demo/ie_parse.c
elif [ "${1:-}" = "--more" ]; then
  # Second exercise: many kinds of findings in one file (see the README).
  exec cppcheck --enable=warning,style,performance,portability \
    --language=c --std=c11 "${COMMON[@]}" examples/analyze_demo/many_findings.c
elif [ "$#" -gt 0 ]; then
  exec cppcheck --enable=warning,style,performance,portability "${COMMON[@]}" "$@"
else
  # Gating mode: defects on the production C++ library. Should pass clean.
  exec cppcheck --enable=warning,performance,portability \
    --language=c++ --std=c++17 -I lib/sentry_core/include \
    "${COMMON[@]}" lib/sentry_core/src
fi
