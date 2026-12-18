#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Mechanically enforce the project's core invariant: the firmware never sends
# attack or raw frames. It must never call a raw-frame transmit API or ship
# anything that injects management frames. (The operator-requested active scan
# uses the driver's normal scan API and only sends standard Probe Requests.) This runs in CI; a match fails the build.
#
# Scope: firmware sources only. Comments/docs are allowed to NAME these APIs
# (to explain what we deliberately avoid), so we scan code lines and strip
# trailing comments before matching.
set -euo pipefail

cd "$(dirname "$0")/.."

# APIs / symbols that would mean the device transmits arbitrary frames.
FORBIDDEN=(
  'esp_wifi_80211_tx'
  'esp_wifi_set_promiscuous_tx'
  'wifi_80211_tx'
  'esp_wifi_action_tx_req'
  'esp_wifi_send_raw'
)

paths=(src firmware examples/arduino)
fail=0

for sym in "${FORBIDDEN[@]}"; do
  # Search code files, ignore // and /* ... */-only lines by stripping them.
  while IFS= read -r -d '' f; do
    # Remove line comments, then grep.
    if sed 's://.*$::' "$f" | grep -nF "$sym" >/dev/null 2>&1; then
      echo "FORBIDDEN transmit API '$sym' found in $f:"
      sed 's://.*$::' "$f" | grep -nF "$sym" || true
      fail=1
    fi
  done < <(find "${paths[@]}" -type f \( -name '*.cpp' -o -name '*.hpp' -o -name '*.h' -o -name '*.ino' \) -print0)
done

if [[ "$fail" -ne 0 ]]; then
  echo
  echo "Transmit guard FAILED."
  exit 1
fi

echo "Transmit guard passed: no raw-frame transmit APIs in firmware."
