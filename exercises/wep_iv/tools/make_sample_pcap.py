#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 WiFi Sentry contributors
#
# Generate a SYNTHETIC WEP capture for the IV-observation exercise.
#
# Modern routers no longer support WEP, so participants cannot stand up a WEP
# AP to capture from. This script fabricates a small, self-contained pcap of
# WEP data frames whose cleartext IVs deliberately repeat, so the exercise can
# be run on any PC regardless of the hardware available.
#
# This is NOT real traffic: there is no real key, no plaintext, no decryption,
# nothing is transmitted. Only the cleartext IV field is meaningful; the
# "encrypted" bytes are filler. The point is purely to observe IV reuse.
#
# Run (own code, so no -I needed): python3 make_sample_pcap.py ../sample/wep_sample.pcap
import os
import struct
import sys

LINKTYPE_IEEE802_11 = 105
BSSID = bytes([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
STA = bytes([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE])


def wep_frame(iv: int) -> bytes:
    """One WEP-protected data frame (FromDS, Protected) carrying `iv` in clear."""
    fc = bytes([0x08, 0x42])  # type=Data, FromDS + Protected
    seq = bytes([0x00, 0x00])
    hdr = fc + bytes([0x00, 0x00]) + STA + BSSID + BSSID + seq
    iv_field = bytes([iv & 0xFF, (iv >> 8) & 0xFF, (iv >> 16) & 0xFF, 0x00])  # IV + KeyID
    body = bytes([0xAB]) * 32  # filler "ciphertext" + ICV, not real
    return hdr + iv_field + body


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "wep_sample.pcap"
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)

    # A deterministic IV sequence with intentional reuse. A weak WEP stack
    # restarts the IV at boot and increments; two such "sessions" overlap, so
    # low IVs recur. We also repeat one specific IV several times.
    ivs = []
    for i in range(40):
        ivs.append(0x000000 + i)  # session A: 0..39
    for i in range(25):
        ivs.append(0x000000 + i)  # session B after a reset: 0..24 reused
    for _ in range(6):
        ivs.append(0x2A7F1C)  # a hot IV that keeps coming back

    magic = 0xA1B2C3D4
    gh = struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535, LINKTYPE_IEEE802_11)
    with open(out, "wb") as f:
        f.write(gh)
        for n, iv in enumerate(ivs):
            frame = wep_frame(iv)
            ts_sec, ts_usec = n // 10, (n % 10) * 100000
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
            f.write(frame)

    print(f"wrote {out}: {len(ivs)} WEP frames, {len(set(ivs))} unique IVs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
