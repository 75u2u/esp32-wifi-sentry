#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 WiFi Sentry contributors
#
# Start over with an EMPTY CTFd inside the existing VM (no need to destroy the
# VM): removes the CTFd container and its data, starts a fresh one, then runs
# the first-run setup and imports every challenge again.
# Registered users, solves and the old admin password are erased.
#
#   vagrant ssh -c "bash /vagrant/provision/reset_ctfd.sh"
set -euo pipefail
REPO="${CTF_REPO:-/vagrant}"

echo "[*] Removing the current CTFd (all users / solves are erased) ..."
sudo docker compose -f "$REPO/ctfd/docker-compose.yml" down -v
rm -f "$REPO/provision/credentials.txt"
rm -rf "$REPO/.ctf"

echo "[*] Regenerating challenge files and the work area ..."
python3 "$REPO/tools/make_dist.py" >/dev/null
sudo CTF_USER="$(id -un)" bash "$REPO/provision/workspace.sh"

echo "[*] Starting a fresh CTFd ..."
sudo docker compose -f "$REPO/ctfd/docker-compose.yml" up -d
for _ in $(seq 1 60); do
  if curl -fsS --noproxy '*' http://localhost:8000/setup >/dev/null 2>&1; then break; fi
  sleep 3
done

echo "[*] First-run setup + challenge import ..."
python3 "$REPO/provision/import_challenges.py"
echo "[*] Done. Open http://localhost:8000  (admin password: provision/credentials.txt)"
