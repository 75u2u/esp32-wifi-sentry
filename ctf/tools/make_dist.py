#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 WiFi Sentry contributors
#
# Regenerate the dist/ artifacts handed to participants for each challenge.
# Deterministic: same bytes every run. All captures are synthetic (see
# ctf_frames.py) -- no real traffic, no key material, no attack payloads.
# The challenges are analysis/detection/secure-coding only.
#
#   python3 make_dist.py          # writes into ../challenges/<cat>/<chal>/dist/
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ctf_frames as cf  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CH = os.path.normpath(os.path.join(HERE, "..", "challenges"))


def write(cat, chal, name, data: bytes):
    d = os.path.join(CH, cat, chal, "dist")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)
    print(f"  {cat}/{chal}/dist/{name}: {len(data)} bytes")


# --- wifi/iv-reuse -----------------------------------------------------------
# A WEP capture where one IV dominates. Flag = that IV.
def gen_iv_reuse():
    frames = []
    for i in range(50):
        frames.append(cf.wep_data("00:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 0x100000 + i))
    for _ in range(18):  # the hot IV, reused far more than any other
        frames.append(cf.wep_data("00:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 0x2A7F1C))
    for i in range(10):
        frames.append(cf.wep_data("00:11:22:33:44:55", "02:aa:bb:cc:dd:ee", 0x100000 + i))
    write("wifi", "iv-reuse", "iv-reuse.pcap", cf.pcap_bytes(frames))


# --- wifi/evil-twin ----------------------------------------------------------
# Two APs beacon the same SSID. The legitimate one is WPA2; the rogue clones
# the SSID on a different BSSID. Flag = the rogue BSSID.
def gen_evil_twin():
    frames = []
    for _ in range(6):
        frames.append(cf.beacon("a0:11:22:00:00:01", "campus-wifi", privacy=True, akm=2))
        frames.append(cf.beacon("b4:33:44:00:00:aa", "guest-net", privacy=True, akm=2))
    for _ in range(4):  # the clone: same SSID, different BSSID
        frames.append(cf.beacon("de:ad:be:ef:00:02", "campus-wifi", privacy=True, akm=2))
    write("wifi", "evil-twin", "evil-twin.pcap", cf.pcap_bytes(frames))


# --- wifi/open-network -------------------------------------------------------
# Several beacons; exactly one AP is open (no Privacy bit, no RSN). Flag = SSID.
def gen_open_network():
    frames = []
    for _ in range(5):
        frames.append(cf.beacon("a0:11:22:00:00:01", "home-5g", privacy=True, akm=2))
        frames.append(cf.beacon("a0:11:22:00:00:02", "office", privacy=True, akm=8))
        frames.append(cf.beacon("c0:ff:ee:00:00:09", "cafe-free-wifi"))  # open
    write("wifi", "open-network", "open-network.pcap", cf.pcap_bytes(frames))


# --- wifi/wpa3-finder ------------------------------------------------------
# Beacons with varied AKM; exactly one advertises SAE (AKM 8 = WPA3). Flag=SSID.
def gen_wpa3_finder():
    frames = []
    for _ in range(5):
        frames.append(cf.beacon("a0:11:22:00:00:01", "legacy-psk", privacy=True, akm=2))
        frames.append(cf.beacon("a0:11:22:00:00:03", "ent-8021x", privacy=True, akm=5))
        frames.append(cf.beacon("a0:11:22:00:00:08", "sae-only-lab", privacy=True, akm=8))
    write("wifi", "wpa3-finder", "wpa3-finder.pcap", cf.pcap_bytes(frames))


# --- wifi/frame-decode -----------------------------------------------------
# A single management frame as hex. Decode subtype (Deauth=0x0C) and the reason
# code in the body. Flag = FLAG{<N>}.
def gen_frame_decode():
    f = bytearray([0xC0, 0x00, 0x00, 0x00])  # Deauth (type 0 subtype 12)
    f += cf.mac("02:aa:bb:cc:dd:ee") + cf.mac("a0:11:22:00:00:01")
    f += cf.mac("a0:11:22:00:00:01") + bytes([0x00, 0x00])  # seq
    f += struct.pack("<H", 7)  # reason code 7 = Class 3 frame from nonassoc STA
    hexstr = f.hex() + "\n"
    write("wifi", "frame-decode", "frame.hex", hexstr.encode())


# --- secure-coding/tlv-parse -------------------------------------------------
# TLV records: [u8 type][u16 BIG-ENDIAN length][value]. Flag bytes are the
# concatenated values of type-0x2A records. A naive little-endian / signed /
# unchecked parser desyncs and over-reads; a correct bounded BE parser recovers
# the flag. (CERT ARR30-C bounds, INT30-C unsigned, careful field decoding.)
def gen_tlv_parse():
    inner = b"trust_the_length"  # -> FLAG{trust_the_length}
    pieces = [inner[0:5], inner[5:11], inner[11:]]
    recs = bytearray()

    def rec(t, val):
        recs.append(t)
        recs.extend(struct.pack(">H", len(val)))  # big-endian length
        recs.extend(val)

    rec(0x00, b"\xde\xad")       # decoy; LE-misread length would run off here
    rec(0x2A, pieces[0])
    rec(0x00, b"noise")          # decoy
    rec(0x2A, pieces[1])
    rec(0x2A, pieces[2])
    rec(0x00, b"\x00\x05tail")   # trailing decoy
    write("secure-coding", "tlv-parse", "records.bin", bytes(recs))


# --- wifi/pmf-audit (advanced) -----------------------------------------------
# A wireless-assessment style capture of one site's APs. Exactly one SAE-only
# (WPA3) AP fails to REQUIRE management frame protection (MFPR=0), which WPA3
# mandates. Flag = that AP's SSID. Reading configuration only -- no traffic.
MFPC, MFPR = 0x0080, 0x0040


def gen_pmf_audit():
    aps = [
        ("a0:11:22:00:10:01", "corp-main", [8], MFPC | MFPR),
        ("a0:11:22:00:10:02", "corp-guest", [2, 8], MFPC),        # transition: allowed
        ("a0:11:22:00:10:03", "corp-iot", [2], 0),                # WPA2 only
        ("a0:11:22:00:10:04", "corp-lab", [8], MFPC),             # finding
        ("a0:11:22:00:10:05", "corp-voice", [8], MFPC | MFPR),
        ("a0:11:22:00:10:06", "corp-ent", [5], MFPC | MFPR),
    ]
    frames = []
    for _ in range(4):
        for bssid, ssid, akms, caps in aps:
            frames.append(cf.beacon(bssid, ssid, privacy=True, akm=akms, rsn_caps=caps))
    write("wifi", "pmf-audit", "pmf-audit.pcap", cf.pcap_bytes(frames))


# --- wifi/deauth-triage (advanced) -------------------------------------------
# An incident-triage capture: normal beacons/data, two ordinary deauths, and a
# dense burst of deauths in BOTH directions around one client. Flag = the MAC
# of the client the burst is aimed at. Detection/analysis of a recording only.
def gen_deauth_triage():
    ap = "a0:11:22:00:20:01"
    c = ["02:aa:bb:00:00:%02x" % i for i in range(1, 6)]
    frames = []
    for i in range(30):                      # ordinary traffic
        if i % 5 == 0:
            frames.append(cf.beacon(ap, "office-5f", privacy=True, akm=2))
        frames.append(cf.protected_data(ap, c[i % 5], i))
    frames.append(cf.deauth(ap, c[1], ap, 3))    # client leaving (normal)
    for i in range(10):
        frames.append(cf.protected_data(ap, c[(i * 2) % 5], 100 + i))
    frames.append(cf.deauth(c[3], ap, ap, 4))    # inactivity timeout (normal)
    for i in range(8):
        frames.append(cf.protected_data(ap, c[i % 5], 200 + i))
    for i in range(22):                      # the burst, both directions
        frames.append(cf.deauth(c[2], ap, ap, 7))
        frames.append(cf.deauth(ap, c[2], ap, 7))
        if i % 6 == 0:
            frames.append(cf.beacon(ap, "office-5f", privacy=True, akm=2))
    for i in range(10):
        frames.append(cf.protected_data(ap, c[(i + 3) % 5 if (i + 3) % 5 != 2 else 0], 300 + i))
    write("wifi", "deauth-triage", "deauth-triage.pcap", cf.pcap_bytes(frames))


def main():
    gen_pmf_audit()
    gen_deauth_triage()
    gen_iv_reuse()
    gen_evil_twin()
    gen_open_network()
    gen_wpa3_finder()
    gen_frame_decode()
    gen_tlv_parse()
    print("dist artifacts generated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
