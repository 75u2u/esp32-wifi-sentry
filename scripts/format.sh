#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Format (or, with --check, verify formatting of) all C++ sources with
# clang-format. Used by CI's `guards` job and by contributors before a PR.
set -euo pipefail
cd "$(dirname "$0")/.."

mapfile -t files < <(find lib firmware src test \
  -type f \( -name '*.cpp' -o -name '*.hpp' -o -name '*.h' \) | sort)

if [[ "${1:-}" == "--check" ]]; then
  clang-format --dry-run --Werror "${files[@]}"
  echo "Formatting OK (${#files[@]} files)."
else
  clang-format -i "${files[@]}"
  echo "Formatted ${#files[@]} files."
fi
