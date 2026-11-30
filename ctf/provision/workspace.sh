#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 WiFi Sentry contributors
#
# Prepare a ready-to-use work area inside the CTF VM so participants need no
# extra installs on their own PC: every challenge's handout is copied to
#   ~/work/<category>/<slug>/        (= ctf/work/ on the host, a shared folder)
# where it can be edited (host editor or nano) and built/run with the tools
# the VM already has (gcc, make, cppcheck, tshark, xxd, python3).
#
# Safe to re-run: it never overwrites a file a participant already changed.
# Use `ctf-reset <slug>` to restore one challenge's original files.
set -euo pipefail

CH_DIR="${CH_DIR:-/vagrant/challenges}"
WORK_DIR="${WORK_DIR:-/vagrant/work}"
CTF_USER="${CTF_USER:-vagrant}"
USER_HOME="${USER_HOME:-/home/$CTF_USER}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
PROFILE_DIR="${PROFILE_DIR:-/etc/profile.d}"

# If the shared folder is not available, fall back to a VM-local directory.
if ! mkdir -p "$WORK_DIR" 2>/dev/null || [ ! -w "$WORK_DIR" ]; then
  WORK_DIR="$USER_HOME/work-local"
  mkdir -p "$WORK_DIR"
fi

for d in "$CH_DIR"/*/*/dist; do
  [ -d "$d" ] || continue
  rel="${d#"$CH_DIR"/}"; rel="${rel%/dist}"
  case "$rel" in _template/*) continue ;; esac
  dst="$WORK_DIR/$rel"
  mkdir -p "$dst"
  cp -r --update=none "$d"/. "$dst"/           # -n: keep anything the participant edited
done

cat > "$WORK_DIR/README.txt" <<'TXT'
CTF の作業フォルダです(仮想マシンの中では ~/work、PC側では ctf\work)。

  vagrant ssh                              # 仮想マシンに入る
  ctf-list                                 # 問題の一覧
  cd ~/work/secure-coding/auth-review      # 問題のフォルダへ
  make && ./check                          # ビルドして実行

ファイルの編集は、PC側のエディタで ctf\work\... を開くか、仮想マシンの中で
nano <ファイル名> を使います。元に戻したいときは ctf-reset <問題名>。

入っている道具: gcc / make / cppcheck / tshark / xxd / python3 / nano
TXT

# ~/work -> the work area
ln -sfn "$WORK_DIR" "$USER_HOME/work"
chown -h "$CTF_USER":"$CTF_USER" "$USER_HOME/work" 2>/dev/null || true
chown -R "$CTF_USER":"$CTF_USER" "$WORK_DIR" 2>/dev/null || true

# ctf-list / ctf-reset helpers
cat > "$BIN_DIR/ctf-list" <<SH
#!/usr/bin/env bash
# List the challenges prepared under ~/work.
cd "$WORK_DIR" && find . -mindepth 2 -maxdepth 2 -type d ! -name "*.bak-*" | sed 's|^\./||' | sort
SH
cat > "$BIN_DIR/ctf-reset" <<SH
#!/usr/bin/env bash
# Restore one challenge's original handout files:  ctf-reset auth-review
set -euo pipefail
name="\${1:-}"
if [ -z "\$name" ]; then echo "usage: ctf-reset <slug>   (see: ctf-list)"; exit 2; fi
src=\$(ls -d "$CH_DIR"/*/"\${name##*/}"/dist 2>/dev/null | head -n 1 || true)
if [ -z "\$src" ]; then echo "no such challenge: \$name"; exit 1; fi
rel="\${src#"$CH_DIR"/}"; rel="\${rel%/dist}"
dst="$WORK_DIR/\$rel"
if [ -d "\$dst" ]; then
  bak="\$dst.bak-\$(date +%Y%m%d-%H%M%S)"
  mv "\$dst" "\$bak"; echo "saved your version to: \$bak"
fi
mkdir -p "\$dst" && cp -r "\$src"/. "\$dst"/
echo "restored: \$dst"
SH
chmod 0755 "$BIN_DIR/ctf-list" "$BIN_DIR/ctf-reset"

# A short hint on login
cat > "$PROFILE_DIR/ctf-work.sh" <<'SH'
if [ -n "${PS1:-}" ] && [ -d "$HOME/work" ]; then
  echo "CTF: 作業フォルダは ~/work です。ctf-list で問題一覧、cat ~/work/README.txt で使い方。"
  if [ -d /repo/scripts ]; then
    echo "講義 STEP4: cd /repo && bash scripts/analyze.sh --demo で静的解析(cppcheck)。"
  fi
fi
SH
echo "[*] Work area ready: $WORK_DIR  (~/work)"
