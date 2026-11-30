#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 WiFi Sentry contributors
#
# CI self-test for the CTF appendix. For every challenge it:
#   1. loads the flag from challenge.yml,
#   2. independently solves the challenge from its dist/ files,
#   3. checks the two match.
# This catches drift between the generator, the dist files and the flags.
#
#   python3 verify.py        # exits non-zero if any challenge fails
import glob
import os
import struct
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
CH = os.path.join(ROOT, "challenges")
CAPTURE = {
    "iv-reuse": "dist/iv-reuse.pcap",
    "evil-twin": "dist/evil-twin.pcap",
    "open-network": "dist/open-network.pcap",
    "wpa3-finder": "dist/wpa3-finder.pcap",
    "pmf-audit": "dist/pmf-audit.pcap",
    "deauth-triage": "dist/deauth-triage.pcap",
}


# ---- tiny 802.11 / pcap helpers --------------------------------------------
def pcap_frames(path):
    with open(path, "rb") as f:
        data = f.read()
    magic = data[:4]
    le = magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")
    # both our files are LE microsecond pcap; endianness of record headers:
    big = magic == b"\xa1\xb2\xc3\xd4"
    off = 24
    out = []
    while off + 16 <= len(data):
        incl = struct.unpack(">I" if big else "<I", data[off + 8:off + 12])[0]
        off += 16
        out.append(data[off:off + incl])
        off += incl
    return out


def mac_str(b):
    return ":".join("%02x" % x for x in b)


def is_type_subtype(frame, ftype, subtype):
    fc0 = frame[0]
    return ((fc0 >> 2) & 3) == ftype and ((fc0 >> 4) & 0xF) == subtype


def beacon_fields(frame):
    """Return (bssid, ssid, privacy, akm or None) for a beacon frame."""
    bssid = mac_str(frame[16:22])
    cap = struct.unpack("<H", frame[34:36])[0]
    privacy = bool(cap & 0x10)
    i = 36
    ssid, akm = "", None
    while i + 2 <= len(frame):
        tag, ln = frame[i], frame[i + 1]
        val = frame[i + 2:i + 2 + ln]
        if tag == 0:
            ssid = val.decode("latin1")
        elif tag == 48 and len(val) >= 4:
            # version(2) group(4) pair_count(2) pair(4*) akm_count(2) akm(4*)
            p = 2 + 4
            pc = struct.unpack("<H", val[p:p + 2])[0]; p += 2 + 4 * pc
            ac = struct.unpack("<H", val[p:p + 2])[0]; p += 2
            if ac >= 1:
                akm = val[p + 3]
        i += 2 + ln
    return bssid, ssid, privacy, akm


def wep_iv(frame):
    if ((frame[0] >> 2) & 3) != 2:
        return None
    if (frame[1] & 0x40) == 0:
        return None
    hdr = 24
    if (frame[1] & 0x03) == 0x03:
        hdr += 6
    if frame[0] & 0x80:
        hdr += 2
    if hdr + 4 > len(frame) or (frame[hdr + 3] & 0x20):
        return None
    return frame[hdr] | (frame[hdr + 1] << 8) | (frame[hdr + 2] << 16)


# ---- per-challenge solvers --------------------------------------------------
def solve_iv_reuse(d):
    counts = {}
    for f in pcap_frames(os.path.join(d, CAPTURE[os.path.basename(d)])):
        iv = wep_iv(f)
        if iv is not None:
            counts[iv] = counts.get(iv, 0) + 1
    top = max(counts, key=counts.get)
    return "FLAG{0x%06x}" % top


def solve_evil_twin(d):
    ssid_bssids = {}
    for f in pcap_frames(os.path.join(d, CAPTURE[os.path.basename(d)])):
        if not is_type_subtype(f, 0, 8):
            continue
        bssid, ssid, _, _ = beacon_fields(f)
        ssid_bssids.setdefault(ssid, {})
        ssid_bssids[ssid][bssid] = ssid_bssids[ssid].get(bssid, 0) + 1
    dup = [s for s, b in ssid_bssids.items() if len(b) > 1][0]
    rogue = min(ssid_bssids[dup], key=ssid_bssids[dup].get)  # fewer beacons = clone
    return "FLAG{%s}" % rogue


def solve_open_network(d):
    for f in pcap_frames(os.path.join(d, CAPTURE[os.path.basename(d)])):
        if not is_type_subtype(f, 0, 8):
            continue
        _, ssid, privacy, akm = beacon_fields(f)
        if not privacy and akm is None:
            return "FLAG{%s}" % ssid
    raise RuntimeError("no open network found")


def solve_wpa3_finder(d):
    for f in pcap_frames(os.path.join(d, CAPTURE[os.path.basename(d)])):
        if not is_type_subtype(f, 0, 8):
            continue
        _, ssid, _, akm = beacon_fields(f)
        if akm == 8:
            return "FLAG{%s}" % ssid
    raise RuntimeError("no SAE AP found")


def rsn_akms_caps(frame):
    """Return (ssid, [akm...], rsn_caps) for a beacon, or (ssid, [], None)."""
    i, ssid, akms, caps = 36, "", [], None
    while i + 2 <= len(frame):
        tag, ln = frame[i], frame[i + 1]
        val = frame[i + 2:i + 2 + ln]
        if tag == 0:
            ssid = val.decode("latin1")
        elif tag == 48:
            p = 2 + 4
            pc = struct.unpack("<H", val[p:p + 2])[0]; p += 2 + 4 * pc
            ac = struct.unpack("<H", val[p:p + 2])[0]; p += 2
            akms = [val[p + 4 * k + 3] for k in range(ac)]; p += 4 * ac
            caps = struct.unpack("<H", val[p:p + 2])[0]
        i += 2 + ln
    return ssid, akms, caps


def solve_pmf_audit(d):
    hits = set()
    for f in pcap_frames(os.path.join(d, CAPTURE[os.path.basename(d)])):
        if not is_type_subtype(f, 0, 8):
            continue
        ssid, akms, caps = rsn_akms_caps(f)
        if akms == [8] and not (caps & 0x0040):   # SAE-only without MFPR
            hits.add(ssid)
    assert len(hits) == 1, hits
    return "FLAG{%s}" % hits.pop()


def solve_deauth_triage(d):
    per_client = {}
    for f in pcap_frames(os.path.join(d, CAPTURE[os.path.basename(d)])):
        if not is_type_subtype(f, 0, 12):
            continue
        a1, a2, bssid = f[4:10], f[10:16], f[16:22]
        client = a1 if a2 == bssid else a2        # the non-AP side
        per_client[client] = per_client.get(client, 0) + 1
    top = max(per_client, key=per_client.get)
    return "FLAG{%s}" % mac_str(top)


def solve_assign_in_if(d):
    import re
    src = os.path.join(d, "dist/door.c")
    r = subprocess.run(["cc", "-Wall", "-Wextra", "-fsyntax-only", src],
                       capture_output=True, text=True)
    m = re.search(r"door\.c:(\d+):\d+: warning: .*assignment", r.stderr)
    if not m:
        raise RuntimeError("no assignment warning: " + r.stderr)
    return "FLAG{%s}" % m.group(1)


def solve_static_first(d):
    import re
    import shutil
    src = os.path.join(d, "dist/rssi.c")
    if shutil.which("cppcheck"):
        r = subprocess.run(["cppcheck", "--enable=warning", src],
                           capture_output=True, text=True)
        m = re.search(r"Uninitialized variable: (\w+)", r.stderr + r.stdout)
        if not m:
            raise RuntimeError("cppcheck did not report it: " + r.stderr)
        return "FLAG{%s}" % m.group(1)
    # Fallback without cppcheck: a local declared with no initializer and then
    # used with a compound assignment.
    text = open(src).read()
    for name in re.findall(r"^\s*int (\w+);", text, re.M):
        if re.search(r"\b%s \+=" % name, text):
            return "FLAG{%s}" % name
    raise RuntimeError("no uninitialized variable found")


def _build_and_run(d, sources, what):
    with tempfile.TemporaryDirectory() as t:
        exe = os.path.join(t, "check")
        r = subprocess.run(
            ["cc", "-O2", "-std=c11", "-I", os.path.join(d, "dist"), "-o", exe]
            + [os.path.join(d, s) for s in sources],
            capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("compile failed: " + r.stderr)
        out = subprocess.run([exe], capture_output=True, text=True).stdout
    for tok in out.split():
        if tok.startswith("FLAG{"):
            return tok
    raise RuntimeError("%s did not print a flag: %s" % (what, out))


def solve_auth_review(d):
    # The shipped (vulnerable) auth.c must NOT yield the flag...
    try:
        _build_and_run(d, ["dist/harness.c", "dist/auth.c"], "vulnerable")
    except RuntimeError:
        pass
    else:
        raise RuntimeError("vulnerable auth.c unexpectedly passes the harness")
    # ...and the reference fix must.
    return _build_and_run(d, ["dist/harness.c", "solution/auth.c"], "solution")


def solve_frame_decode(d):
    hexstr = open(os.path.join(d, "dist/frame.hex")).read().strip()
    frame = bytes.fromhex(hexstr)
    assert is_type_subtype(frame, 0, 12), "not a deauth"
    reason = struct.unpack("<H", frame[24:26])[0]
    return "FLAG{%d}" % reason


def solve_tlv_parse(d):
    buf = open(os.path.join(d, "dist/records.bin"), "rb").read()
    i, out = 0, bytearray()
    while i + 3 <= len(buf):
        t = buf[i]
        ln = (buf[i + 1] << 8) | buf[i + 2]
        i += 3
        if i + ln > len(buf):
            break
        if t == 0x2A:
            out += buf[i:i + ln]
        i += ln
    return "FLAG{%s}" % out.decode()


def solve_bounded_copy(d):
    with tempfile.TemporaryDirectory() as t:
        exe = os.path.join(t, "check")
        r = subprocess.run(
            ["cc", "-O2", "-std=c11", "-I", os.path.join(d, "dist"),
             "-o", exe, os.path.join(d, "dist/harness.c"),
             os.path.join(d, "solution/sanitize.c")],
            capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("compile failed: " + r.stderr)
        out = subprocess.run([exe], capture_output=True, text=True).stdout
    for tok in out.split():
        if tok.startswith("FLAG{"):
            return tok
    raise RuntimeError("solution did not print a flag: " + out)


SOLVERS = {
    "wifi/iv-reuse": solve_iv_reuse,
    "wifi/evil-twin": solve_evil_twin,
    "wifi/open-network": solve_open_network,
    "wifi/wpa3-finder": solve_wpa3_finder,
    "wifi/frame-decode": solve_frame_decode,
    "wifi/pmf-audit": solve_pmf_audit,
    "wifi/deauth-triage": solve_deauth_triage,
    "secure-coding/assign-in-if": solve_assign_in_if,
    "secure-coding/static-first": solve_static_first,
    "secure-coding/auth-review": solve_auth_review,
    "secure-coding/tlv-parse": solve_tlv_parse,
    "secure-coding/bounded-copy": solve_bounded_copy,
}


def flag_of(chal_dir):
    with open(os.path.join(chal_dir, "challenge.yml")) as f:
        y = yaml.safe_load(f)
    flags = y.get("flags", [])
    return flags[0] if flags else None


def main():
    # Every challenge.yml must have a solver, and every solver a challenge.
    ymls = glob.glob(os.path.join(CH, "*", "*", "challenge.yml"))
    found = {os.path.relpath(os.path.dirname(p), CH).replace(os.sep, "/") for p in ymls}
    missing = found - set(SOLVERS) - {"_template/example"}
    if missing:
        print("No solver for:", ", ".join(sorted(missing)))
        return 1

    fails = 0
    for key, solver in sorted(SOLVERS.items()):
        d = os.path.join(CH, key)
        want = flag_of(d)
        try:
            got = solver(d)
        except Exception as e:  # noqa: BLE001
            print("  [FAIL] %-28s solver error: %s" % (key, e))
            fails += 1
            continue
        if got == want:
            print("  [ ok ] %-28s %s" % (key, got))
        else:
            print("  [FAIL] %-28s got %r want %r" % (key, got, want))
            fails += 1
    print("\n%d/%d challenges verified." % (len(SOLVERS) - fails, len(SOLVERS)))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
