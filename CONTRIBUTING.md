<!-- SPDX-License-Identifier: MIT -->
# Contributing

Thanks for your interest! This project doubles as a teaching example of secure
embedded C/C++, so contributions are held to that standard.

## Ground rules

1. **No attack or raw-frame transmit paths, ever.** WiFi Sentry listens. The
   only transmission is the standard active scan (Probe Requests through the
   normal scan API) when the operator types `scan active`. Pull requests that
   add frame injection, deauthentication, evil-twin APs, or any raw-frame TX
   will not be merged and will fail the `check_receive_only.sh` CI guard.
2. **Put logic in `sentry_core` with a test.** New parsing or detection logic
   belongs in the portable core so it can be unit-tested on the host. Hardware
   code in `firmware/` should stay a thin wrapper.
3. **Keep it memory-safe.** The parser handles hostile input. Bounds-check every
   buffer walk; the sanitizer CI job must stay green.

## Development workflow

```bash
# Build & test the portable core (no hardware needed)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build -C Debug --output-on-failure

# Sanitizer build
cmake -S . -B build-san -DSENTRY_SANITIZERS=ON
cmake --build build-san -j && ./build-san/sentry_tests

# Firmware build (requires PlatformIO)
pio run -e esp32dev

# Format and guards (run before you push)
./scripts/format.sh
./scripts/check_receive_only.sh
```

## Style

- C++17, 4-space indent, formatted by `clang-format` (`.clang-format` in repo).
  Run `./scripts/format.sh`; CI checks with `--check`.
- Public headers get Doxygen-style `///` comments. Explain *why*, not just
  *what*.
- Keep functions small and allocation off the hot path.

## Commit messages & PRs

- Write clear, imperative commit subjects (`Add RSN SAE classification`).
- Describe the change and its testing in the PR. Reference any issue it closes.
- A PR should pass all four CI jobs (core tests, sanitizers, firmware build,
  guards) before review.

## Adding a detector (example)

1. Add the logic to `lib/sentry_core/src/detectors.cpp` behind a
   `DetectorConfig` flag/threshold.
2. Add a unit test in `test/sentry_core/test_detectors.cpp` using
   `frame_builder.hpp` to synthesize the triggering frames.
3. If it produces a new alert kind, extend `AlertKind` + `to_string`.
4. Surface it in the serial console if useful.

By contributing, you agree your contributions are licensed under the MIT License.
