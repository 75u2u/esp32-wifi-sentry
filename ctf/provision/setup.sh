#!/usr/bin/env bash
# Provision the CTF VM: Docker + CTFd + challenge import. Idempotent-ish:
# safe to re-run. Runs as root inside the VM (see Vagrantfile).
#
# Proxy support: when the host passes VM_HTTP_PROXY etc. (see Vagrantfile and
# ctf/README.md), the VM is configured to use the organization's proxy for apt,
# Docker image pulls, pip/ctfcli and curl. An optional organization root CA
# (for proxies that inspect TLS) can be added to the VM's trust store.
set -euo pipefail

REPO=/vagrant
CTF_USER="${SUDO_USER:-vagrant}"

# ---- Proxy configuration (optional) ------------------------------------------
HTTP_PROXY="${HTTP_PROXY:-}"
HTTPS_PROXY="${HTTPS_PROXY:-$HTTP_PROXY}"
# Never send local traffic (CTFd on localhost, the setup/import step) to the proxy.
NO_PROXY="localhost,127.0.0.1,::1${NO_PROXY:+,$NO_PROXY}"
PROXY_CA="${PROXY_CA:-}"

APT_PROXY_CONF=/etc/apt/apt.conf.d/95seccamp-proxy
DOCKER_PROXY_CONF=/etc/systemd/system/docker.service.d/http-proxy.conf
ENV_FILE=/etc/environment

strip_env_proxy() {  # remove lines we manage from /etc/environment
  sed -i -E '/^(http_proxy|https_proxy|no_proxy|HTTP_PROXY|HTTPS_PROXY|NO_PROXY|REQUESTS_CA_BUNDLE|PIP_CERT)=/d' "$ENV_FILE"
}

if [ "$HTTP_PROXY" = "none" ]; then
  echo "[*] Removing previously configured proxy settings ..."
  rm -f "$APT_PROXY_CONF" "$DOCKER_PROXY_CONF"
  strip_env_proxy
  HTTP_PROXY=""; HTTPS_PROXY=""
  if command -v docker >/dev/null 2>&1; then systemctl daemon-reload; systemctl restart docker; fi
elif [ -n "$HTTP_PROXY" ]; then
  echo "[*] Using proxy: http=$HTTP_PROXY https=$HTTPS_PROXY (no_proxy=$NO_PROXY)"
  export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" no_proxy="$NO_PROXY"
  export HTTP_PROXY HTTPS_PROXY NO_PROXY
  cat > "$APT_PROXY_CONF" <<EOF
Acquire::http::Proxy "$HTTP_PROXY";
Acquire::https::Proxy "$HTTPS_PROXY";
EOF
  strip_env_proxy
  {
    echo "http_proxy=$HTTP_PROXY";  echo "HTTP_PROXY=$HTTP_PROXY"
    echo "https_proxy=$HTTPS_PROXY"; echo "HTTPS_PROXY=$HTTPS_PROXY"
    echo "no_proxy=$NO_PROXY";      echo "NO_PROXY=$NO_PROXY"
  } >> "$ENV_FILE"
fi

if [ -n "$PROXY_CA" ]; then
  # Path is relative to the ctf/ folder on the host (= /vagrant in the VM).
  CA_SRC="$REPO/${PROXY_CA//\\//}"
  if [ ! -f "$CA_SRC" ]; then
    echo "[!] PROXY_CA file not found: $CA_SRC"; exit 1
  fi
  echo "[*] Adding organization root CA: $CA_SRC"
  cp "$CA_SRC" /usr/local/share/ca-certificates/seccamp-org-ca.crt
  update-ca-certificates >/dev/null
  # pip/requests (ctfcli) use their own CA bundle unless told otherwise.
  export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
  export PIP_CERT=/etc/ssl/certs/ca-certificates.crt
  grep -q '^REQUESTS_CA_BUNDLE=' "$ENV_FILE" || {
    echo "REQUESTS_CA_BUNDLE=$REQUESTS_CA_BUNDLE"; echo "PIP_CERT=$PIP_CERT"; } >> "$ENV_FILE"
fi

# ---- Preflight: can the VM reach the servers it must download from? -------
# Probes over HTTP(S) with curl so the check goes through the proxy when one
# is configured. Fails early with a clear message instead of apt noise.
echo "[*] Checking access to download servers ..."
URLS=(
  "http://archive.ubuntu.com/ubuntu/"
  "http://security.ubuntu.com/ubuntu/"
  "https://download.docker.com/linux/ubuntu/gpg"
  "https://registry-1.docker.io/v2/"
  "https://pypi.org/simple/"
)
FAILED=0; TLS_ISSUE=0; AUTH_ISSUE=0
for url in "${URLS[@]}"; do
  if code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 "$url" 2>/dev/null); then rc=0; else rc=$?; fi
  if [ "$rc" -eq 0 ] && [ "$code" != "407" ]; then
    echo "    ok    $url"
  elif [ "$code" = "407" ]; then
    echo "    FAIL  $url  (proxy requires authentication)"; FAILED=1; AUTH_ISSUE=1
  elif [ "$rc" -eq 56 ] && [ -n "$HTTP_PROXY" ]; then
    echo "    FAIL  $url  (proxy refused this destination)"; FAILED=1
  elif [ "$rc" -eq 60 ] || [ "$rc" -eq 35 ] || [ "$rc" -eq 77 ]; then
    echo "    FAIL  $url  (TLS certificate not trusted)"; FAILED=1; TLS_ISSUE=1
  else
    echo "    FAIL  $url  (curl exit $rc)"; FAILED=1
  fi
done
if [ "$FAILED" -ne 0 ]; then
  echo
  echo "[!] The VM cannot reach some download servers (FAIL above)."
  echo "    This step needs network access only once; afterwards the CTF runs locally."
  if [ -z "$HTTP_PROXY" ]; then
    echo "    - If this network requires a proxy, set it on the host and re-run"
    echo "      (see 'Proxy' in ctf/README.md), then: vagrant provision"
    echo "    - Otherwise re-run on a network where these downloads are allowed."
  else
    echo "    - Check the proxy address/port with your network administrator, and"
    echo "      whether the destinations marked FAIL are permitted through it."
  fi
  [ "$AUTH_ISSUE" -eq 1 ] && echo "    - The proxy asks for credentials: ask the administrator how to authenticate."
  [ "$TLS_ISSUE" -eq 1 ] && echo "    - The proxy inspects TLS: provide the organization's root CA via VM_PROXY_CA."
  echo "    Do not work around the organization's network policy."
  exit 1
fi

echo "[*] Installing Docker Engine + Compose plugin ..."
if ! command -v docker >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  apt-get install -y ca-certificates curl gnupg python3 python3-pip python3-venv
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
    | gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
  usermod -aG docker "$CTF_USER" || true
fi

# Docker daemon pulls images itself, so it needs the proxy in its own unit.
if [ -n "$HTTP_PROXY" ]; then
  mkdir -p "$(dirname "$DOCKER_PROXY_CONF")"
  cat > "$DOCKER_PROXY_CONF" <<EOF
[Service]
Environment="HTTP_PROXY=$HTTP_PROXY"
Environment="HTTPS_PROXY=$HTTPS_PROXY"
Environment="NO_PROXY=$NO_PROXY"
EOF
  systemctl daemon-reload
  systemctl restart docker
fi
[ -n "$PROXY_CA" ] && systemctl restart docker   # pick up the new CA

echo "[*] Installing the tools the challenges use (so participants install nothing) ..."
export DEBIAN_FRONTEND=noninteractive
# gcc/make (build), cppcheck (static analysis), tshark (pcap), xxd (hex dump), nano (edit)
apt-get install -y build-essential cmake python3-yaml cppcheck tshark xxd nano >/dev/null

echo "[*] Generating challenge dist artifacts ..."
python3 "$REPO/tools/make_dist.py"

echo "[*] Preparing the participants' work area (~/work) ..."
CTF_USER="$CTF_USER" bash "$REPO/provision/workspace.sh"

echo "[*] Starting CTFd ..."
docker compose -f "$REPO/ctfd/docker-compose.yml" up -d

echo "[*] Waiting for CTFd to answer ..."
for _ in $(seq 1 60); do
  if curl -fsS --noproxy '*' http://localhost:8000/setup >/dev/null 2>&1; then break; fi
  sleep 3
done

echo "[*] First-run setup + challenge import ..."
# Run the importer as the unprivileged user so ctfcli's config lands in the repo.
# Pass the proxy/CA settings through so pip can install ctfcli.
sudo -u "$CTF_USER" \
  --preserve-env=http_proxy,https_proxy,no_proxy,HTTP_PROXY,HTTPS_PROXY,NO_PROXY,REQUESTS_CA_BUNDLE,PIP_CERT \
  python3 "$REPO/provision/import_challenges.py" || {
  echo "[!] Import step did not complete (see the message above)."
  echo "    To start over with an empty CTFd without rebuilding the VM:"
  echo "      vagrant ssh -c \"bash /vagrant/provision/reset_ctfd.sh\""
}

echo "[*] Done. Open http://localhost:8000  (admin / see provision/credentials.txt)"
