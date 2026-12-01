<!-- SPDX-License-Identifier: MIT -->
# WiFi Sentry

A **receive-only** Wi-Fi and BLE airspace monitor for the ESP32, built as a
teaching project for secure embedded C/C++.

[![CI](https://github.com/OWNER/esp32-wifi-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/esp32-wifi-sentry/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![platform: ESP32](https://img.shields.io/badge/platform-ESP32-brightgreen.svg)](https://www.espressif.com/)

WiFi Sentry listens to the 802.11 management frames in the air around it,
classifies the networks it sees, and raises alerts on the textbook signatures of
a Wi-Fi attack — deauthentication floods, rogue "evil-twin" access points,
open and weak-crypto networks, hidden SSIDs. It can save **your own** network's
traffic to a `.pcap` for inspection in Wireshark, and it scans nearby BLE
advertisements passively. Everything is surfaced on a small password-protected
web dashboard.

> **It only ever listens.** There is no deauth injection, no beacon spam, no
> evil-twin AP, no raw-frame transmit path anywhere in this firmware — by design,
> and enforced in CI (see [`scripts/check_receive_only.sh`](scripts/check_receive_only.sh)).
> This makes it safe to build, run, and learn from on a network you own.

---

## 日本語概要

ESP32 1台で作る、**受信専用**のWi-Fi / BLEセキュリティ監視デバイスです。
周囲の管理フレームを観測して、deauth(認証解除)フラッド・なりすましAP・
暗号化の弱いAP・隠しSSIDなどを検知し、パスワード保護されたWebダッシュボードに
表示します。自分のネットワークの通信は`.pcap`保存してWiresharkで解析できます。

**送信を伴う攻撃機能(deauth送信・evil twin・ビーコン偽装)は一切実装していません。**
受信専用であることはCIで機械的に検証しています。自分が管理する/許可された
ネットワークでのみ使用してください。法的注意は [`docs/LEGAL.md`](docs/LEGAL.md) を参照。

セキュリティキャンプ等のワークショップ教材としての進め方は
[`docs/WORKSHOP.md`](docs/WORKSHOP.md) にあります。

---

## Features

| | Capability | Notes |
|---|---|---|
| 📡 | **AP survey** | SSID, BSSID, channel, security (OPEN/WEP/WPA/WPA2/WPA3) |
| ⚠️ | **Weak-network alerts** | Open and WEP/WPA-TKIP networks flagged |
| 🛡️ | **Deauth / disassoc flood detection** | Sliding-window per-BSSID counter |
| 👻 | **Hidden-SSID detection** | Zero-length SSID beacons |
| 👯 | **Evil-twin / rogue-AP detection** | One SSID advertised by multiple BSSIDs |
| 🔎 | **Probe-request monitoring** | Including randomised-MAC detection |
| 💾 | **Packet capture (pcap)** | Your own BSSID only; opens in Wireshark |
| 🔵 | **Passive BLE scan** | Advertisement listener; never connects |
| 💡 | **Real-time alerts** | Severity-coded onboard-LED blink + serial + web |
| 🔐 | **Secure by construction** | NVS-stored secrets, HTTP Basic auth, output encoding |

## Why it's structured this way

The interesting logic — frame parsing, threat detection, pcap serialization,
alert de-duplication, SSID sanitization — lives in **`lib/sentry_core`**, a
portable C++17 library with **no Arduino or ESP-IDF dependency**. That means it
is unit-tested on a normal host compiler and runs in CI with
AddressSanitizer/UBSan on every push. The ESP32-specific code
(`firmware/`, `src/`) is a thin layer that feeds captured bytes into the core.

```
┌────────────── ESP32 firmware (firmware/, src/) ──────────────┐
│  promiscuous RX ──▶ FreeRTOS queue ──▶ poll()                │
│  WebServer + Basic auth    LittleFS pcap    passive BLE scan │
└───────────────────────────────┬──────────────────────────────┘
                                 │  calls (no hardware deps)
┌────────────────────────────────▼─────────────────────────────┐
│  lib/sentry_core   dot11 parse · detectors · pcap · alerts    │
│                    sanitize    ← host-unit-tested, ASan-clean │
└───────────────────────────────────────────────────────────────┘
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full picture,
[`docs/SECURE_CODING.md`](docs/SECURE_CODING.md) for the trust-boundary model and
the rule → code → test map (CERT C / MISRA), and
[`docs/WIFI_PRIMER.md`](docs/WIFI_PRIMER.md) for how 802.11 works, the threats and
attack cases, and how to defend, and
[`docs/CVE_LAB.md`](docs/CVE_LAB.md) for the receive-only vulnerability-exposure
indicators (WPS/Reaver, WPA2-WPA3 downgrade, PMKID/handshake, KRACK) — detection
of the *conditions* these attacks need, never the attacks themselves.

## Hardware

- Any ESP32 dev board (classic ESP32, ESP32-S3, or ESP32-C3). Nothing else is
  required — not even extra sensors. The onboard LED is the alert indicator.

## Quick start

### 1. Build and run the unit tests (no hardware needed)

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build -C Debug --output-on-failure
```

### 2. Provision secrets (one time)

Secrets are **never** compiled into the firmware. Flash the provisioning sketch,
then type your credentials into the serial monitor:

```bash
pio run -e provision -t upload
pio device monitor        # answer the prompts, then reflash the main firmware
```

### 3. Flash the monitor firmware + dashboard assets

```bash
pio run -e esp32dev -t upload          # firmware
pio run -e esp32dev -t uploadfs        # web dashboard (LittleFS)
pio device monitor
```

The serial log prints the dashboard URL. In the default **SoftAP** mode, connect
your phone/PC to the `WiFiSentry-xxxx` network and open `http://192.168.4.1`.
Log in as `admin` with the password you provisioned.

To instead join your existing Wi-Fi, build with
`-DSENTRY_NET_MODE=::sentry::cfg::NetMode::Station` and provision the station
SSID/password.

## Configuration

All compile-time defaults are in [`firmware/include/app_config.hpp`](firmware/include/app_config.hpp):
channel-hopping list, BLE scan cadence, detector thresholds, the pcap size cap,
and the connectivity mode. Detector thresholds are also overridable at runtime
through `sentry::DetectorConfig`.

## Project layout

```
lib/sentry_core/     portable, host-tested core (parse/detect/pcap/alerts)
firmware/            ESP32 wrappers (sniffer, BLE, web, storage, LED)
src/                 main.cpp (monitor) + provision.cpp (credential setup)
data/                web dashboard served from LittleFS
test/                host unit tests + tiny test harness
exercises/           hands-on coding labs (e.g. wep_iv: write the IV analyzer)
ctf/                 appendix CTF — CTFd in a throwaway VM, extensible challenges
scripts/             format + receive-only guard
docs/                architecture, legal notes, workshop guide
```

The optional appendix CTF lives in [`ctf/`](ctf/README.md): a Vagrant-built VM
running CTFd with wifi / secure-coding challenges at three levels (beginner,
intermediate, advanced), all analysis- and
defense-oriented (no attacks, no cracking), and easy to extend.

## Security & responsible use

This is a defensive, educational tool. Use it only on networks you own or are
explicitly authorised to assess. Passive monitoring, packet capture, and even
BLE scanning can be regulated where you live. Japanese users must read
[`docs/LEGAL.md`](docs/LEGAL.md) (電波法・不正アクセス禁止法). To report a
vulnerability in this project, see [`SECURITY.md`](SECURITY.md).

## Contributing

Issues and pull requests are welcome. Please read
[`CONTRIBUTING.md`](CONTRIBUTING.md); in short: run `./scripts/format.sh`, keep
new logic in `sentry_core` with a unit test, and never add a transmit path.

## License

MIT — see [`LICENSE`](LICENSE).

## Arduino IDE でそのまま使えるスケッチ

講義の STEP 2–3 で使うスケッチは `examples/arduino/` にあります。書き写しは不要で、
Arduino IDE で開くか、全文をコピーして貼り付けるだけです(`hello/` は書き込み確認用、
`vulnerable/` はわざと弱点を残した学習用)。詳しくは `examples/arduino/README.md`。
