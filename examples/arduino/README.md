# Arduino IDE 用スケッチ(講義 STEP 2–3)

書き写さずに使える完成コードです。Arduino IDE の「ファイル → 開く」で
`.ino` を開くか、全文をコピーして新規スケッチに貼り付けてください。

| スケッチ | 使う場面 | 書き換える箇所 |
|---|---|---|
| `hello/hello.ino` | 書き込み環境の確認(LEDとシリアル出力) | なし |
| `vulnerable/vulnerable.ino` | わざと弱点を残した版を動かし、自分で調べる | `ssid` と `password` の2行 |

準備: ボードマネージャで「esp32 by Espressif Systems」を入れ、
ボードは「ESP32 Dev Module」、シリアルモニタは 115200 baud。

> **`vulnerable.ino` は学習用です。** 自分のESP32と自分のネットワークだけで動かし、
> 演習後は安全な版(`firmware/`)で上書きしてください。弱点は STEP 4 で直します。
> どちらのスケッチも電波の送信機能(フレームの注入など)は持ちません。
