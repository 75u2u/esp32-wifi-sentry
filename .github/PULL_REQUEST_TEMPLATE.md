<!-- SPDX-License-Identifier: MIT -->
## What does this change?

Briefly describe the change and why.

## Checklist

- [ ] Logic lives in `lib/sentry_core` where practical, with a unit test
- [ ] `ctest --test-dir build -C Debug` passes
- [ ] Sanitizer build passes (`cmake -S . -B build-san -DSENTRY_SANITIZERS=ON`)
- [ ] `./scripts/format.sh --check` passes
- [ ] `./scripts/check_receive_only.sh` passes (no transmit path added)
- [ ] Firmware still builds (`pio run -e esp32dev`) if `firmware/` or `src/` changed
- [ ] Docs/CHANGELOG updated if behavior changed

## Notes for reviewers
