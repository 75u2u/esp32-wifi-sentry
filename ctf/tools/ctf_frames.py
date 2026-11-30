# SPDX-License-Identifier: MIT
# Copyright (c) 2026 WiFi Sentry contributors
#
# Shared, dependency-free builders for SYNTHETIC 802.11 captures used by the
# CTF challenges. Everything here fabricates frames byte by byte: there is no
# real traffic, no real key, no plaintext. Only the fields a challenge asks
# about are meaningful; the rest is filler.
#
# Used by make_dist.py (to generate each challenge's dist/ files) and by
# verify.py (the CI self-test that re-solves every challenge).
import struct

LINKTYPE_IEEE802_11 = 105
BROADCAST = b"\xff\xff\xff\xff\xff\xff"


def mac(s: str) -> bytes:
    """'de:ad:be:ef:00:02' -> 6 bytes."""
    return bytes(int(b, 16) for b in s.split(":"))


def pcap_bytes(frames) -> bytes:
    """Wrap a list of raw 802.11 frames as a little-endian microsecond pcap."""
    out = bytearray()
    out += struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_IEEE802_11)
    for n, f in enumerate(frames):
        out += struct.pack("<IIII", n // 10, (n % 10) * 100000, len(f), len(f))
        out += f
    return bytes(out)


def wep_data(bssid: str, sta: str, iv: int) -> bytes:
    """A WEP-protected data frame (FromDS, Protected) carrying `iv` in clear."""
    b = bytearray([0x08, 0x42, 0x00, 0x00])  # Data, FromDS + Protected
    b += mac(sta) + mac(bssid) + mac(bssid)
    b += bytes([0x00, 0x00])  # seq
    b += bytes([iv & 0xFF, (iv >> 8) & 0xFF, (iv >> 16) & 0xFF, 0x00])  # IV + KeyID
    b += bytes([0xAB]) * 32  # filler
    return bytes(b)


def _rsn_element(akms, caps: int = 0) -> bytes:
    """RSN IE (tag 48) advertising CCMP group+pairwise and the given AKM suites.
    caps = RSN Capabilities (0x0040 = MFPR "PMF required", 0x0080 = MFPC "PMF capable")."""
    if isinstance(akms, int):
        akms = [akms]
    body = bytearray()
    body += struct.pack("<H", 1)  # version
    body += bytes([0x00, 0x0F, 0xAC, 0x04])  # group: CCMP
    body += struct.pack("<H", 1)  # pairwise count
    body += bytes([0x00, 0x0F, 0xAC, 0x04])  # pairwise: CCMP
    body += struct.pack("<H", len(akms))  # akm count
    for a in akms:
        body += bytes([0x00, 0x0F, 0xAC, a])  # akm suite selector
    body += struct.pack("<H", caps)  # RSN capabilities
    return bytes([48, len(body)]) + bytes(body)


def beacon(bssid: str, ssid: str, *, privacy: bool = False,
           akm=None, channel: int = 6, rsn_caps: int = 0) -> bytes:
    """A Beacon frame. privacy=True sets the Privacy cap bit (WEP or RSN).
    akm set adds an RSN element (2=PSK, 5=802.1X-SHA256, 6=PSK-SHA256, 8=SAE...)."""
    f = bytearray([0x80, 0x00, 0x00, 0x00])  # Beacon
    f += BROADCAST + mac(bssid) + mac(bssid)
    f += bytes([0x00, 0x00])  # seq
    f += bytes(8)  # timestamp
    f += struct.pack("<H", 100)  # beacon interval
    cap = 0x0001 | (0x0010 if privacy else 0)  # ESS + (Privacy)
    f += struct.pack("<H", cap)
    ssid_b = ssid.encode()
    f += bytes([0x00, len(ssid_b)]) + ssid_b  # SSID
    f += bytes([0x01, 0x04, 0x82, 0x84, 0x8B, 0x96])  # supported rates
    f += bytes([0x03, 0x01, channel & 0xFF])  # DS param (channel)
    if akm is not None:
        f += _rsn_element(akm, rsn_caps)
    return bytes(f)


def deauth(dst: str, src: str, bssid: str, reason: int) -> bytes:
    """A Deauthentication frame (type 0 / subtype 12) with a reason code."""
    f = bytearray([0xC0, 0x00, 0x00, 0x00])
    f += mac(dst) + mac(src) + mac(bssid)
    f += bytes([0x00, 0x00])  # seq
    f += struct.pack("<H", reason)
    return bytes(f)


def protected_data(bssid: str, sta: str, n: int) -> bytes:
    """A CCMP-looking protected data frame (FromDS). Payload is filler only."""
    b = bytearray([0x08, 0x42, 0x00, 0x00])
    b += mac(sta) + mac(bssid) + mac(bssid)
    b += bytes([0x00, 0x00])
    b += bytes([n & 0xFF, (n >> 8) & 0xFF, 0x00, 0x20, 0, 0, 0, 0])  # CCMP hdr, ExtIV
    b += bytes([0xCD]) * 24
    return bytes(b)
