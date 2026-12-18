<!-- SPDX-License-Identifier: MIT -->
# Architecture

WiFi Sentry is split into a **portable core** and a **thin device layer**. The
split is deliberate: all the logic worth testing has no hardware dependency, so
it is verified on a host compiler (and under sanitizers) in CI, and the
microcontroller code stays small enough to read in one sitting.

## Layers

### `lib/sentry_core` — portable C++17, no Arduino/ESP-IDF

| Module | Responsibility |
|---|---|
| `mac` | 48-bit MAC address value type (compare, hash, format, flag queries) |
| `dot11` | Defensive, bounds-checked 802.11 management-frame parser |
| `pcap` | libpcap writer over an abstract `ByteSink` (LINKTYPE 105) |
| `detectors` | Stateful, bounded threat detectors feeding the alert engine |
| `alerts` | Fixed-memory alert aggregation with de-duplication + observer |
| `sanitize` | HTML/log output encoding for attacker-controlled SSIDs |

No module here allocates on a hot path beyond small bounded containers, and
none `#include`s a hardware header. Every one has a unit test under
`test/sentry_core/`.

### `firmware/` + `src/` — ESP32 glue

| Module | Responsibility |
|---|---|
| `wifi_sniffer` | Enables promiscuous RX; copies frames to a FreeRTOS queue; `poll()` parses + detects + fills the AP table; `scan()` runs a passive or active scan |
| `ble_scanner` | Passive BLE advertisement scanner into a bounded table |
| `serial_console` | Reads command lines from USB serial and prints tables (parsing/formatting in `sentry_core`) |
| `led_indicator` | Non-blocking severity-coded blink state machine |
| `app_config` | Compile-time defaults |
| `src/main.cpp` | Wiring, the boot screen, and the `loop()` scheduler |

## Data flow

```
  radio (promiscuous RX, management frames only)
        │   promiscuous_cb  — runs in the Wi-Fi task; copy only
        ▼
  FreeRTOS queue (fixed depth; frames dropped if full, never blocks RX)
        │   WifiSniffer::poll()  — runs in loop()
        ▼
  sentry::parse()  ──▶  DetectorEngine::observe()  ──▶  AlertEngine::raise()
        │                                                    │
        │ (if capture active & frame ∈ own BSSID)             ├─▶ serial log
        ▼                                                    ├─▶ LED blink
  PcapWriter → LittleFsSink → /capture.pcap                  └─▶ web /api/alerts
```

### Why a queue instead of parsing in the callback

The promiscuous RX callback runs in the Wi-Fi task. Doing heap allocation or
map lookups there risks stalling the stack and dropping frames unpredictably.
The callback therefore does the minimum — copy the frame into a fixed-size
queue entry — and all parsing/detection happens in `poll()` on the main loop.
Back-pressure is handled by dropping (counted), never by blocking.

## Concurrency & memory

- The RX callback and `poll()` communicate **only** through the FreeRTOS queue.
- Detector state (AP/SSID/station tables) is touched only from `poll()`
  (single-threaded w.r.t. detection).
- All detector and alert state is capacity-capped; exceeding a cap evicts the
  least-recently-seen entry. Memory use is bounded regardless of airspace size.

## Security properties

- **No network surface.** The device joins no network and hosts none, so there
  is no remote interface to attack and no credential to store.
- **Untrusted console input.** Command lines have a fixed maximum length and
  numbers are range-checked before they index anything (ARR30-C).
- **Output encoding.** SSIDs and BLE names are attacker-controlled; control
  characters are replaced before they reach the terminal (CWE-150/117).
- **Defensive parsing.** Every element walk is bounds-checked against the frame
  length, so malformed captures cannot read out of bounds (verified under ASan).
- **No attack frames.** No raw-frame transmit API is referenced anywhere in the
  firmware; CI enforces this. The only transmission is the operator-requested
  active scan (`scan active`), which uses the driver's normal scan and sends
  ordinary Probe Requests.

## Testing

- `test/sentry_core/*` — unit tests for every core module, built by
  `CMakeLists.txt` and run via `ctest`.
- A second CI job rebuilds the suite with `-fsanitize=address,undefined`.
- `test/support/frame_builder.hpp` assembles in-memory 802.11 frames as parser
  input — these byte buffers are test fixtures only and are never transmitted.
