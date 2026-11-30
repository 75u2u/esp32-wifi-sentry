// SPDX-License-Identifier: MIT
// STEP 2 準備: 最初のスケッチ。書き込み環境が動くことを確かめる。
// Wi-Fi は使わない。LED とシリアル出力だけ。
//
// 使い方: Arduino IDE の「ファイル → 開く」でこのファイルを開くか、
//         全文をコピーして新規スケッチに貼り付け、→(書き込み)を押す。

void setup() {             // 起動時に1回
  Serial.begin(115200);    // PCへ文字を送る準備
  pinMode(2, OUTPUT);      // 2番ピン = 基板のLED(ボードにより違う)
}

void loop() {              // ずっと繰り返す
  digitalWrite(2, HIGH);   // LEDを点ける
  delay(500);              // 0.5秒待つ
  digitalWrite(2, LOW);    // LEDを消す
  delay(500);
  Serial.println("hello from ESP32");
}
