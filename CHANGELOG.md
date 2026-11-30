<!-- SPDX-License-Identifier: MIT -->
# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `examples/analyze_demo/many_findings.c` (+ solution): a second static-analysis
  exercise with 13 small functions that trigger 13 kinds of cppcheck findings;
  run it with `scripts/analyze.sh --more` / `analyze.ps1 -More`.
- `examples/analyze_demo/test_count.c`: a tiny test that catches the third bug
  static analysis misses; `solution/ie_parse.c` now fixes the same three
  functions as the exercise file (it previously held unrelated functions).
- `examples/arduino/`: ready-to-open Arduino IDE sketches for the lecture
  (`hello.ino`, and the deliberately vulnerable `vulnerable.ino` for STEP 2–3),
  so students open or paste the code instead of retyping it from slides.
- Appendix CTF under `ctf/`: a throwaway Vagrant VM running CTFd 3.8.6 that
  imports the challenges, so participants play without touching their host
  (provider notes for Intel/Windows/Linux and Apple Silicon; a Docker-only
  path too). Seven static-file challenges across wifi / secure-coding / device
  (WEP IV reuse, open network, evil-twin detection, 802.11 frame decode,
  WPA3/SAE identification, a TLV-parser fix, a bounded-copy STR31-C fix),
  all analysis/detection/secure-coding — no attacks, no cracking, synthetic
  captures only. Deterministic dist generator (`tools/make_dist.py`), a
  structure validator and a solver-based self-test (`tests/`), and a
  `_template/` + docs for adding categories and challenges.
- WEP exercise no longer needs a WEP-capable router (current consumer routers
  are WPA2/WPA3 only): ships a synthetic sample capture
  `exercises/wep_iv/sample/wep_sample.pcap` (generator in `tools/`; no real
  traffic or key) and `wep_iv_observe`, a dependency-free pcap reader
  (linktype 105) that runs the participant's own analyzer over a capture and
  reports IV reuse. Live capture from a legacy AP is now optional.
- Hands-on coding exercise `exercises/wep_iv/`: participants implement the WEP
  IV extractor and a bounded IV-reuse tracker themselves (TODO skeleton +
  reference `solution/`, standalone CMake, host tests, ASan/UBSan on by
  default) and learn CERT C / MISRA C secure coding for untrusted-input
  parsing (EXP34-C null check, ARR30-C bounds, INT30-C unsigned composition,
  EXP45-C no assignment in condition). Receive-only IV *observation*; no
  decryption or key recovery. New companion deck slide and EXERCISES.md §7b.
- Reusable `sentry/wep` module (IV extraction + `WepIvTracker`), a
  `WepIvReuse` alert and detector, and host unit tests, wired into the parse
  pipeline (`ParsedFrame::wep_encrypted`/`wep_iv`).
- WEP IV-reuse *observation* experiment (docs/EXERCISES.md, deck): optional
  own-network data-frame pcap capture (`kCaptureDataFrames`, default off, only
  while a capture runs and still own-BSSID-filtered) so the repeating IVs can be
  seen in Wireshark. No key recovery is performed; nothing is transmitted.
- Receive-only vulnerability-exposure indicators (detection of the conditions,
  never the attacks; no key/PMKID extraction): WPS enabled (Reaver), WPA2/WPA3
  transition downgrade (Dragonblood class), 4-way handshake / PMKID capturable
  (offline-crack exposure), and a KRACK key-reinstallation indicator
  (repeated EAPOL msg3). EAPOL-Key parsing added to `dot11`, new detectors and
  alert kinds, host unit tests, and `docs/CVE_LAB.md`.
- Firmware optionally receives EAPOL-Key data frames (`kCaptureEapol`); the RX
  callback admits only EAPOL handshake frames, never general data traffic.

## [0.1.0] - 2026-10-21

Initial public release.

### Added

- Portable, host-tested core library `sentry_core`:
  - defensive 802.11 management-frame parser with security classification
    (OPEN / WEP / WPA / WPA2 / WPA3 / WPA2-WPA3 transition);
  - threat detectors: open/weak-crypto networks, deauth/disassoc flood,
    hidden SSID, evil-twin / BSSID collision, probe-request flood;
  - libpcap writer (LINKTYPE 105) over an abstract byte sink;
  - fixed-memory alert engine with de-duplication and an observer hook;
  - SSID sanitization for HTML/log/JSON output.
- ESP32 firmware (receive-only):
  - promiscuous RX via a FreeRTOS queue, parsed off the Wi-Fi task;
  - passive BLE advertisement scanner;
  - password-protected web dashboard (status, alerts, BLE, capture control);
  - own-BSSID-filtered pcap capture to LittleFS with a size cap;
  - severity-coded onboard-LED alert indicator;
  - NVS-backed credential storage and a one-time provisioning sketch.
- Host unit tests (41 cases) with a dependency-free harness; AddressSanitizer /
  UBSan build.
- GitHub Actions CI: core tests, sanitizers, PlatformIO firmware build, and a
  receive-only guard + clang-format check.
- Documentation: README, architecture, Japanese legal notice, workshop guide.

[Unreleased]: https://github.com/OWNER/esp32-wifi-sentry/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/OWNER/esp32-wifi-sentry/releases/tag/v0.1.0
