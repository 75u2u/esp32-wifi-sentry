# Appendix: ワークショップ CTF

講義の付録として遊べる小さな CTF 一式です。**CTFd** を載せた使い捨ての仮想マシンを
Vagrant で各自の環境に建て、手元を汚さずに問題へ取り組めます。問題は 2 カテゴリ
(**wifi / secure-coding**)で、それぞれに**初級・中級・上級**の
3レベルがあります。あとから自由に増やせます。

> **方針(本体リポジトリと同じ):** すべて**受信・解析・検知・セキュアコーディング修正**の
> 問題です。配布された pcap やソースを解析してフラグを見つける、脆弱なコードを安全に
> 直すとフラグが出る、という形。電波の送信、攻撃の実行、鍵の解読(クラック)は扱いません。
> 対象は**自分の/配布された素材**だけです。フラグ形式は `FLAG{...}`。

## 動かす(Vagrant)

必要なもの: [Vagrant](https://developer.hashicorp.com/vagrant) と仮想化プロバイダ。
最初の `vagrant up` だけネットワークが要ります(CTFd イメージと pip パッケージの取得)。

```bash
cd ctf
vagrant up                      # VM を建てて CTFd を起動、問題を自動取り込み
# ブラウザで http://localhost:8000 を開く
#   管理者ログインは provision/credentials.txt(VM内 /vagrant/provision/)
vagrant halt                    # 止める
vagrant destroy -f              # まるごと消す(ホストには何も残らない)
```

### プロバイダの選び方(ホストのアーキテクチャで変わる)

| ホスト | 推奨プロバイダ | 備考 |
|--------|----------------|------|
| Intel Mac / Windows / Linux | VirtualBox(既定) | そのまま `vagrant up` |
| Apple Silicon (M1〜) | VirtualBox 7.1+(arm64)、VMware Fusion+`vagrant-vmware-desktop`、または Parallels | arm64 box を使う。x86 の box は動きません |

環境変数で上書きできます(ファイル編集不要):

```bash
VM_PROVIDER=vmware_desktop VM_BOX=bento/ubuntu-24.04 vagrant up
# VM_CPUS / VM_MEMORY も指定可
```

### Windows での手順

1. **仮想化を有効にする**: タスクマネージャー →パフォーマンス→CPU の「仮想化: 有効」を確認。
   無効なら BIOS/UEFI で Intel VT-x / AMD-V を有効にする。
2. **ツールをダウンロードしてインストール**(VirtualBox → Vagrant の順、管理者権限が必要)。
   バージョンは 2026年11月時点で VirtualBox 7.2 系、Vagrant 2.4 系。

   > **講義当日より前に済ませてください。** VirtualBox のインストール中は
   > 仮想ネットワークアダプタが追加されるため、**ネットワークが一時的に切れます**。
   > オンライン講義の最中に入れると通話が落ちます。

   **方法A: winget(おすすめ・コマンド2行)**
   Windows 10 (1809以降) / 11 には winget が最初から入っています。
   スタートメニューで「PowerShell」を右クリック →「管理者として実行」:
   ```powershell
   winget install --id Oracle.VirtualBox -e
   winget install --id Hashicorp.Vagrant -e
   ```
   途中で同意を求められたら `Y`。終わったら **Windows を再起動**します
   (Vagrant は再起動後に PATH が通ります)。

   **方法B: 公式サイトから手動で**
   1. VirtualBox: <https://www.virtualbox.org/wiki/Downloads> の
      「**Windows hosts**」をクリック → `VirtualBox-7.2.x-xxxxxx-Win.exe` を保存。
      ダブルクリックで起動し、基本は「Next」のまま進める。
      「Network Interfaces」の警告(一時切断)が出たら「Yes」、
      デバイスソフトウェアのインストール確認も「インストール」。
      - 「**Microsoft Visual C++ 2019 Redistributable** が必要」と出た場合は、
        Microsoft 公式の <https://aka.ms/vs/17/release/vc_redist.x64.exe> を入れてから
        VirtualBox のインストーラを再実行する。
   2. Vagrant: <https://developer.hashicorp.com/vagrant/install> の
      「Windows」→ **AMD64** の「Download」→ `vagrant_2.4.x_windows_amd64.msi` を保存。
      ダブルクリック → ライセンス同意 →「Install」。最後に再起動を求められたら再起動。
   3. (任意)改ざん確認: 各配布ページに載っている SHA256 と照合できます。
      ```powershell
      Get-FileHash .\vagrant_2.4.9_windows_amd64.msi -Algorithm SHA256
      ```

   **インストールの確認**(再起動後、普通の PowerShell で):
   ```powershell
   vagrant --version            # 例: Vagrant 2.4.9
   & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" --version   # 例: 7.2.x
   ```
   両方バージョンが出れば OK。

   **(推奨)OS イメージを事前に取得**しておくと、当日の `vagrant up` が速くなります
   (約1GB。自宅などの回線で):
   ```powershell
   vagrant box add bento/ubuntu-24.04 --provider virtualbox
   ```

   > **Arm 版 Windows(Snapdragon 搭載ノートなど)の場合:** この Vagrant 構成は
   > x86_64 前提なので動きません。下の「Docker だけ」の方法を使ってください。
3. **リポジトリを取得**: zip を展開する(推奨)か `git clone`。clone でも
   `.gitattributes` によりスクリプトは LF のまま取得されます。
   展開先は**半角英数字・スペースなし**のパス(例 `C:\work\esp32-wifi-sentry`)。
4. **PowerShell** で起動:
   ```powershell
   cd C:\work\esp32-wifi-sentry\ctf
   vagrant up
   ```
   初回は box と CTFd の取得で 10〜20 分ほど。終わったら
   ブラウザで `http://localhost:8000` を開く。
5. **ログイン**: 管理者パスワードは共有フォルダ経由でホスト側の
   `ctf\provision\credentials.txt` に出ています。受講者は CTFd の「Register」で
   自分のアカウントを作って参加します。
6. **問題を解く**: ビルドや解析に使う道具(gcc / make / cppcheck / tshark / xxd)は
   すべて VM に入っているので、**PC側に追加のインストールは要りません**。
   配布ファイルも VM の `~/work` に展開済みです(PC側では `ctf\work`)。
   ```powershell
   vagrant ssh
   # VM 内
   ctf-list                                   # 問題の一覧
   cd ~/work/secure-coding/auth-review
   make && ./check                            # ビルドして実行
   cd ~/work/secure-coding/static-first && cppcheck --enable=warning rssi.c
   cd ~/work/wifi/open-network && tshark -r open-network.pcap | head
   ```
   - ファイルの編集は、PC側のエディタで `ctf\work\...` を開く(保存すれば VM 側に
     すぐ反映)か、VM の中で `nano <ファイル名>` を使います。
   - 元に戻したいときは `ctf-reset auth-review`(自分の版は `.bak-日時` に退避)。
   - Wi-Fi の問題は、PC に Wireshark があればそれで、なければ VM の `tshark` で解けます。
   - `/repo` はリポジトリ全体です(`cd /repo/exercises/wep_iv && cmake -S . -B build && cmake --build build`)。
7. **片付け**: `vagrant halt`(停止)/ `vagrant destroy -f`(VM削除)。
   VirtualBox と Vagrant 自体も不要ならアンインストール。

**よくあるつまずき**
- `vagrant box add` / `vagrant up` で
  `Failed to connect to vagrantcloud.com port 443 ... Could not connect to server`
  → ボックス名ではなく**ネットワーク**の問題(到達できずタイムアウト)。
  1. 切り分け: `Test-NetConnection vagrantcloud.com -Port 443` が
     `TcpTestSucceeded : False` なら経路で遮断されています(社内ネットワーク・VPN・
     ファイアウォールなど)。
  2. いちばん確実なのは**別回線で取得**(自宅回線やスマホのテザリング)。ボックスの
     取得は最初の1回だけなので、それ以降は社内回線でも動きます
     (ただし VM 内で Docker イメージや apt を取得する初回の `vagrant up` も
     外部に出られる回線で行うこと)。
  3. プロキシ経由でしか外に出られない環境では、PowerShell で
     `$env:HTTPS_PROXY="http://<プロキシ>:<ポート>"`(`HTTP_PROXY` も同様)を
     設定してから実行。証明書エラーに変わったら、社内のルート CA を含む PEM を
     `$env:SSL_CERT_FILE` で指定する。VM 内の通信にも同じプロキシが必要になるため、
     この場合は講師に相談してください。
  4. **オフライン配布**: 別回線で `.box` ファイルを入手して
     (Vagrant レジストリの Web ページの box 画面からダウンロード可能)、
     `vagrant box add bento/ubuntu-24.04 C:\work\ubuntu-24.04.box` で登録するか、
     `$env:VM_BOX_URL="file:///C:/work/ubuntu-24.04.box"; vagrant up` とする。
     講師が USB や共有ドライブで `.box` を配れば、回線の弱い受講者も助かります。
- `VERR_VMX_NO_VMX` などで起動しない → 手順 1 の仮想化設定。
- 起動が極端に遅い / VirtualBox が Hyper-V と衝突 → Hyper-V・WSL2・
  「メモリ整合性」が有効だと VirtualBox は低速モードになります。
  遅いだけなら待つ。それでも動かなければ、下の **Docker だけ** の方法
  (Docker Desktop)に切り替えるのが簡単です。
- ポート 8000 が使用中 → Vagrant が自動で別ポートに振り替え、`vagrant up` の
  出力に表示します(例 `8000 (guest) => 2200 (host)`)。

### プロキシ経由でしか外に出られないネットワークの場合

組織が提供している**正式なプロキシ**を、VM の中の apt / Docker / pip に設定できます。
初回の設定処理(ダウンロード)にだけ使われ、CTFd 本体(localhost)への通信には使われません。

1. **プロキシのアドレスを確認する**
   - 「設定」→「ネットワークとインターネット」→「プロキシ」の「手動プロキシ」欄、または
     PowerShell で `netsh winhttp show proxy`。
   - 「セットアップ スクリプトを使う」(PAC ファイル)だけが設定されている場合、
     アドレスは画面に出ません。ネットワーク管理者に「プロキシのホスト名とポート」を
     確認してください。
2. **PowerShell で設定して実行する**(`ctf` フォルダで)
   ```powershell
   $env:VM_HTTP_PROXY  = "http://proxy.example.co.jp:8080"
   $env:VM_HTTPS_PROXY = "http://proxy.example.co.jp:8080"   # 通常は同じ値
   # 任意: プロキシを通さない社内ドメイン
   # $env:VM_NO_PROXY  = ".example.co.jp"
   vagrant provision          # VM 起動済みなら。未作成なら vagrant up
   ```
   `HTTPS_PROXY` も `http://` で始めるのが普通です(プロキシとの間は HTTP で、
   その中を HTTPS が通るため)。
3. **証明書エラー(`TLS certificate not trusted`)が出る場合**
   プロキシが通信を検査していて、組織独自のルート証明書が必要です。管理者から
   ルート証明書(Base64 / PEM 形式)をもらい、`ctf\provision\` に置いて指定します:
   ```powershell
   $env:VM_PROXY_CA = "provision\org-root-ca.crt"   # ctf フォルダからの相対パス
   vagrant provision
   ```
4. **認証付きプロキシ(`proxy requires authentication`)の場合**
   `http://ユーザー:パスワード@host:port` の形式で書けますが、資格情報が VM 内の
   設定ファイルに平文で残ります。扱いは管理者に相談してください
   (記号はURLエンコードが必要。例 `@`→`%40`)。
5. **あとで解除する**: `$env:VM_HTTP_PROXY="none"; vagrant provision`

設定処理の最初に、必要な配布サーバーへ届くかを確認し、届かない先と理由
(未許可・認証・証明書)を表示して止まります。組織のネットワーク方針の範囲内で
使ってください。

### Vagrant を使わない場合(Docker だけ)

VM を使わず、ホストの Docker で CTFd だけ建てることもできます:

```bash
cd ctf
python3 tools/make_dist.py                       # 配布物を生成
docker compose -f ctfd/docker-compose.yml up -d  # CTFd を起動
python3 provision/import_challenges.py           # 初期設定+問題取り込み
```

## CTFd を空の状態からやり直す

問題の名前やカテゴリを変えたあとや、管理者パスワードが分からなくなったときは、VM を
作り直さずに CTFd だけを初期化できます(登録ユーザーと解答記録は消えます):

```powershell
vagrant ssh -c "bash /vagrant/provision/reset_ctfd.sh"
```

CTFd のコンテナとデータを消して起動し直し、初期設定と全問の取り込みをやり直します。
新しい管理者パスワードは `provision/credentials.txt` に出ます。

## 問題一覧

| カテゴリ | レベル | slug | 概要 | pt |
|----------|--------|------|------|----|
| wifi | 初級 | open-network | ビーコンから暗号化なしの AP を見つける | 50 |
| wifi | 初級 | evil-twin | 正規APと別のBSSIDで同じSSIDを名乗る偽APを検知する | 50 |
| wifi | 中級 | frame-decode | 1 枚の管理フレームを手で読んで Reason Code を出す | 75 |
| wifi | 中級 | wpa3-finder | RSN/AKM を読んで WPA3(SAE)の AP を特定する | 75 |
| wifi | 中級 | iv-reuse | WEP の pcap で最も再利用された IV を探す | 75 |
| wifi | 上級 | pmf-audit | 無線診断: SAEのみなのに PMF が必須でない AP を RSN Capabilities から見つける | 125 |
| wifi | 上級 | deauth-triage | インシデント調査: Deauth が集中した端末を両方向の記録から特定する | 125 |
| secure-coding | 初級 | assign-in-if | コンパイラ警告から「条件式での代入」の行を見つける | 50 |
| secure-coding | 初級 | static-first | cppcheck の指摘から未初期化変数を見つける | 50 |
| secure-coding | 中級 | tlv-parse | バグ入り TLV パーサを直して(BE・符号なし・境界)フラグを復元 | 100 |
| secure-coding | 中級 | bounded-copy | `strcpy` を STR31-C に沿って安全化、境界テストに通るとフラグ表示 | 100 |
| secure-coding | 上級 | auth-review | 管理画面の認証関数をレビューして fail-closed・完全一致に直す | 125 |
|  |  |  | 合計 | **1000** |

**レベルの考え方:**

- **初級**(50点): 講義スライドの知識だけで、フィルタ1つ・警告1行を読めば解ける。
- **中級**(75〜100点): フレームの構造やバイト順を自分で読み解く、仕様に合わせてコードを直す。
- **上級**(125点): 無線LAN診断やコードレビューの現場に近い形。複数の条件を組み合わせて
  判断する、複数の不備を見つけて直す。

どのレベルも**設定の読み取り・記録の解析・コードの修正**だけで、送信・攻撃・解読は
扱いません。問題名の先頭に `[初級]` / `[中級]` / `[上級]` が付き、CTFd のタグ
(`beginner` / `intermediate` / `advanced`)でも絞り込めます。

wifi の問題は Wireshark で解けます。本体の `lib/sentry_core`(RSN/AKM 分類)や
`exercises/wep_iv`(IV 解析器)の成果もそのまま使えます。

## 問題を増やす

1. `challenges/_template/example/` をコピーして
   `challenges/<category>/<slug>/` に置き、`challenge.yml` を編集。
2. 配布物は `dist/` に。生成物なら `tools/make_dist.py` に生成関数を追加。
3. `tests/verify.py` の `SOLVERS` に「独立に解く関数」を足す(CI が
   `flags[0]` と一致するか確認)。
4. 取り込み: `ctf challenge install challenges/<category>/<slug>`。

新カテゴリはディレクトリを足すだけで増やせます(取り込みは `_template` 以外の
すべての `challenge.yml` を対象にします)。

## CI / セルフテスト

```bash
python3 tools/make_dist.py     # 配布物を生成(決定的)
python3 tests/validate.py      # 各 challenge.yml の形式・ファイル存在を検査
python3 tests/verify.py        # 全問を独立に解いてフラグ一致を確認
```

`tests/verify.py` は pcap を自前でパースし、secure-coding の問題は
`solution/` をビルドして「正しく直すとフラグが出る」ことまで確認します。

## 注意

- **ベースイメージの配布元について:** 既定の `bento/ubuntu-24.04` は HashiCorp の公開
  Vagrant レジストリ(HCP Vagrant)から取得しますが、このサービスは段階的に廃止予定です
  (公式の告知を参照)。長く運用する場合は `.box` ファイルを講師側で保管・配布し
  (GitHub Releases や共有ドライブなど)、`VM_BOX_URL` で指定する運用に切り替えてください。
- この CTFd はローカル VM 用です。公開インターネットに晒さないでください。
- 配布物はすべて合成データ(実通信・実鍵なし)です。
- `provision/credentials.txt` に管理者パスワードが入ります(VM 内のみ、0600)。

## 講義中に仮想マシンで静的解析をする(STEP 4)

cppcheck と gcc は仮想マシンに入っているので、PC側に入れる必要はありません。
リポジトリ全体が仮想マシンの `/repo` に見えています。

```bash
cd ctf
vagrant up            # STEP 1 のうちに始めておく(初回は10〜20分)
vagrant ssh           # 仮想マシンに入る
cd /repo
bash scripts/analyze.sh --demo     # 練習用コードを cppcheck で検査(指摘が出る)
gcc -fanalyzer -Wall -Wextra -c examples/analyze_demo/ie_parse.c -o /tmp/ie.o   # gcc の解析でも確認
bash scripts/analyze.sh            # 教材本体は指摘ゼロ
```

直すファイルは `examples/analyze_demo/ie_parse.c` です。PC側のエディタで開いて保存すれば、
仮想マシン側にすぐ反映されます(仮想マシンの中で `nano` を使ってもかまいません)。
VirtualBox と Vagrant のインストールだけは、講義より前に済ませてください。
