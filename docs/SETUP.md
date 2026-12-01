<!-- SPDX-License-Identifier: MIT -->
# セットアップ / Setup (Windows · macOS · Linux)

必要なハードウェアは **ESP32開発ボード1枚とUSBケーブルだけ**。追加のセンサーや
モジュールは不要です。ソフトウェアは3つのOSすべてで同じ手順になるよう、
クロスプラットフォームのツールだけを使います。

## 共通で必要なもの

| 用途 | ツール | 備考 |
|---|---|---|
| ソース取得 | Git | — |
| ホスト側ビルド/テスト | CMake 3.16+ と C++17コンパイラ | テストはPCだけで動く(実機不要) |
| 実機への書き込み | PlatformIO Core (`pip install platformio`) | Python 3.9+ が必要 |
| パケット確認(任意) | Wireshark | pcapを開く |

実機書き込みでは、多くのボードで **USB-UARTドライバ**(CP210x または CH34x)が必要です。
ボードのチップに合わせて導入してください。

---

## Windows

- **コンパイラ**:次のどちらか。
  - Visual Studio 2022(「C++によるデスクトップ開発」)— 付属のCMakeでそのままビルド可。
  - もしくは **WSL2 (Ubuntu)** に `sudo apt install build-essential cmake git` — Linux手順がそのまま使える。
- **PlatformIO**:PowerShell で `py -m pip install platformio`。
- ドライバ:デバイスマネージャーでCOMポートを確認。認識されない場合はCP210x/CH34xドライバを入れる。
- 注意:WSL2から実機へ書き込むにはUSBパススルー(`usbipd-win`)が必要。難しければ
  **Windows側のPlatformIO** から書き込み、テストはWSLで、という分担でもよい。

## macOS

- **コンパイラ**:`xcode-select --install`(Command Line Tools)で clang と make が入る。
  CMake は `brew install cmake`。
- **PlatformIO**:`pip3 install platformio`。
- ドライバ:最近のmacOSはCH34x/CP210xを標準認識することが多い。ポートは
  `/dev/cu.usbserial-*` または `/dev/cu.wchusbserial-*`。
- Apple Silicon / Intel どちらも可。

## Linux

- **コンパイラ**:`sudo apt install build-essential cmake git`(Debian/Ubuntu系)。
- **PlatformIO**:`pip install platformio`。
- シリアルポートの権限:`sudo usermod -aG dialout $USER` を実行して再ログイン
  (ポートは `/dev/ttyUSB0` など)。

---

## 接続の3パターン(Wi-Fiが使えないPCでも参加できる)

検知結果は **シリアル(USB)とLED** で観察できるので、講義の中心はネットワーク
なしで進みます。ダッシュボードや `curl` を使うときだけネットワークが要ります。
自分のPC環境に合うレーンを選んでください。

| レーン | 接続 | できること | PCのWi-Fi |
|---|---|---|---|
| **A(全員)** | USBのみ | ビルド/テスト/ASan・書き込み・**シリアルで検知を観察**・LED・pcapはファイルで解析 | 不要 |
| **B(推奨)** | ESP32をWi-Fiへ(Station)、PCは同じルータに有線でも可 | Aに加えてダッシュボード・`curl`/`nmap`・ブラウザ操作 | 不要(有線でよい) |
| **C(代替)** | ESP32のSoftAPにスマホ/PCで接続 | ダッシュボード。PC内蔵Wi-Fiで繋ぐならオンライン通話は別回線で | 使う場合のみ |

- **レーンBの作り方**:Stationモードでビルドします。
  ```
  pio run -e esp32dev -t upload \
    --project-option="build_flags=-DSENTRY_NET_MODE=::sentry::cfg::NetMode::Station"
  ```
  もしくは `platformio.ini` の `[env:esp32dev]` に同じ `build_flags` を足す。
  接続先SSID/パスワードは provisioning で入力します(README参照)。デバイスのIPは
  シリアルに表示されるので、それを `curl http://<ip>/...` で使います。
- **レーンC(SoftAP、既定)**:`WiFiSentry-xxxx` にスマホで接続し `http://192.168.4.1`。
  単一アダプタのノートPCで繋ぐと通話が切れるので、ダッシュボードはスマホ推奨。
- **どのレーンでも**、セキュアコーディングの学習目標は達成できます。迷ったらAで開始。

## 動作確認(全OS共通・実機不要)

```
git clone https://github.com/75u2u/esp32-wifi-sentry
cd esp32-wifi-sentry
cmake -S . -B build
cmake --build build
ctest --test-dir build -C Debug --output-on-failure
```

`100% tests passed, 0 tests failed out of 1` が出れば準備完了です。実機の書き込み手順は
[README](../README.md#quick-start) を参照してください。

## うまくいかないとき

- **CMakeが古い**:3.16未満だと失敗します。新しい版を入れてください。
- **COM/シリアルポートが見えない**:USB-UARTドライバとケーブル(データ通信対応か)を確認。
- **PlatformIOが最初のビルドで時間がかかる**:ESP32プラットフォームを初回だけ
  ダウンロードするためです(ネット接続が必要)。2回目以降は速くなります。
- **オンライン受講で詰まったら**:まずホスト側テスト(実機不要)まで進めておけば、
  実機の問題は後追いで解決できます。講師に状況を伝えてください。
