#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 WiFi Sentry contributors
#
# Automate CTFd first-run setup, mint an admin API token, then install every
# challenge with ctfcli. Idempotent: skips setup if CTFd is already configured,
# and ctfcli "install" is safe to re-run (it syncs).
#
# Targets CTFd 3.8.x running locally at http://localhost:8000. Uses only the
# standard library for setup; shells out to ctfcli for the import.
import http.cookiejar
import os
import re
import secrets
import subprocess
import sys
import urllib.parse
import urllib.request

BASE = os.environ.get("CTFD_URL", "http://localhost:8000")
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, ".."))
ADMIN_USER = "admin"
ADMIN_EMAIL = "admin@seccamp.local"

cj = http.cookiejar.CookieJar()
# CTFd is local: never route these requests through a proxy, even when the
# VM has proxy variables set for its downloads.
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                     urllib.request.HTTPCookieProcessor(cj))


def get(path):
    with opener.open(BASE + path, timeout=30) as r:
        return r.read().decode("utf-8", "replace")


def post(path, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(BASE + path, data=body)
    with opener.open(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def nonce(html):
    m = re.search(r"'csrfNonce':\s*\"([0-9a-f]+)\"", html) or \
        re.search(r'name="nonce"[^>]*value="([0-9a-f]+)"', html)
    if not m:
        raise RuntimeError("could not find CSRF nonce")
    return m.group(1)


def final_path(path):
    """Path we end up on after redirects (CTFd redirects instead of erroring)."""
    with opener.open(BASE + path, timeout=30) as r:
        return urllib.parse.urlparse(r.geturl()).path


def already_set_up():
    # A configured CTFd redirects /setup away; a fresh one serves the form there.
    return final_path("/setup").rstrip("/") != "/setup"


CRED = os.path.join(HERE, "credentials.txt")
RESET_HINT = ("    To start over with an empty CTFd (users and solves are erased):\n"
              "      vagrant ssh -c \"bash /vagrant/provision/reset_ctfd.sh\"")


def saved_password():
    try:
        with open(CRED) as f:
            m = re.search(r"password:\s*(\S+)", f.read())
            return m.group(1) if m else None
    except OSError:
        return None


def main():
    password = os.environ.get("CTFD_ADMIN_PASSWORD") or secrets.token_urlsafe(12)

    if not already_set_up():
        html = get("/setup")
        post("/setup", {
            "ctf_name": "SecCamp 2026 Appendix CTF",
            "ctf_description": "Wi-Fi / secure-coding challenges (beginner / intermediate / advanced)",
            "user_mode": "users",
            "name": ADMIN_USER,
            "email": ADMIN_EMAIL,
            "password": password,
            "ctf_theme": "core-beta",
            "nonce": nonce(html),
        })
        cred = CRED
        with open(cred, "w") as f:
            f.write("CTFd admin\n  user: %s\n  email: %s\n  password: %s\n"
                    % (ADMIN_USER, ADMIN_EMAIL, password))
        try:
            os.chmod(cred, 0o600)
        except OSError:
            pass  # shared folders (e.g. VirtualBox vboxsf on Windows) may refuse chmod
        print("[*] CTFd configured. Admin password saved to", cred)
    else:
        # Never overwrite credentials.txt here: it holds the real admin password.
        password = os.environ.get("CTFD_ADMIN_PASSWORD") or saved_password()
        if not password:
            print("[!] CTFd is already configured but no admin password is known")
            print("    (provision/credentials.txt is missing).")
            print(RESET_HINT)
            return 1
        print("[*] CTFd already configured; logging in with the saved admin password.")

    # Log in and mint an API token.
    login = get("/login")
    post("/login", {"name": ADMIN_USER, "password": password, "nonce": nonce(login)})
    if final_path("/settings").rstrip("/") != "/settings":
        print("[!] Could not log in to CTFd as admin: the password in")
        print("    provision/credentials.txt does not match this CTFd.")
        print(RESET_HINT)
        return 1
    settings = get("/settings")
    token_json = post_json("/api/v1/tokens", {}, nonce(settings))
    token = token_json

    # Point ctfcli at this instance, then install each challenge.
    ctf_dir = os.path.join(REPO, ".ctf")
    os.makedirs(ctf_dir, exist_ok=True)
    with open(os.path.join(ctf_dir, "config"), "w") as f:
        f.write("[config]\nurl = %s\naccess_token = %s\n\n[challenges]\n" % (BASE, token))

    ensure_ctfcli()
    import glob
    for yml in sorted(glob.glob(os.path.join(REPO, "challenges", "*", "*", "challenge.yml"))):
        d = os.path.dirname(yml)
        if os.path.basename(os.path.dirname(d)) == "_template":
            continue
        print("[*] installing", os.path.relpath(d, REPO))
        r = subprocess.run(["ctf", "challenge", "install", d], cwd=REPO,
                           capture_output=True, text=True)
        out = (r.stdout or "") + (r.stderr or "")
        if r.returncode != 0 or "already" in out.lower():
            # Already present in this CTFd: update it in place instead.
            r = subprocess.run(["ctf", "challenge", "sync", d], cwd=REPO,
                               capture_output=True, text=True)
            out = (r.stdout or "") + (r.stderr or "")
        if out.strip():
            print("    " + out.strip().replace("\n", "\n    "))
    print("[*] Import complete. Visit", BASE)
    return 0


def post_json(path, data, csrf):
    import json
    req = urllib.request.Request(
        BASE + path, data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "CSRF-Token": csrf})
    with opener.open(req, timeout=60) as r:
        return json.loads(r.read())["data"]["value"]


def ensure_ctfcli():
    try:
        subprocess.run(["ctf", "--help"], capture_output=True, check=True)
    except Exception:
        subprocess.run([sys.executable, "-m", "pip", "install", "--user", "--break-system-packages",
                        "ctfcli"], check=True)
        os.environ["PATH"] = os.path.expanduser("~/.local/bin") + ":" + os.environ["PATH"]


if __name__ == "__main__":
    sys.exit(main())
