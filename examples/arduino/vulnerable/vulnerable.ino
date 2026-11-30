// SPDX-License-Identifier: MIT
//
// ============================================================================
//  警告: これは「わざと弱点を残した」学習用スケッチです(STEP 2–3)。
//  - 自分のESP32と、自分のWi-Fi(またはスマホのテザリング)だけで動かす。
//  - 演習が終わったら、安全な版(firmware/)を書き込んで上書きする。
//  - このまま使い続けたり、製品や公開物の土台にしたりしない。
// ============================================================================
//
// 使い方:
//   1. Arduino IDE の「ファイル → 開く」でこのファイルを開く
//      (または全文をコピーして新規スケッチに貼り付ける)。
//   2. 下の「★書き換える」の2行だけ、自分のWi-Fiに合わせる。
//   3. →(書き込み)を押し、シリアルモニタ(115200 baud)でIPアドレスを見る。
//
// 残してある弱点(STEP 4 で直す):
//   問題A  Wi-Fiのパスワードをソースに直接書いている        (CERT MSC41-C)
//   問題B  周りのAPのSSIDを、そのままHTMLに入れている        (CERT STR02-C)
//   問題C  /config にログインがなく、誰でも設定を読める       (fail-open)

#include <WiFi.h>
#include <WebServer.h>

// ★書き換える: 自分のWi-Fiの名前とパスワード            ← 問題A
const char* ssid     = "my-home-wifi";
const char* password = "hunter2hunter2";

WebServer server(80);

// "/" : 周りのWi-Fiを探して一覧を返す
void handleRoot() {
  String html = "<h1>Scanner</h1>";
  int n = WiFi.scanNetworks();
  for (int i = 0; i < n; i++)
    html += WiFi.SSID(i) + "<br>";                        // ← 問題B
  server.send(200, "text/html", html);
}

// "/config" : 設定を返す
void handleConfig() {
  // STEP 3(レーンA): 何が外へ出ていくかをシリアルで確かめる
  Serial.printf("served: pass=%s\n", password);
  // 誰でも設定を読めてしまう                              ← 問題C
  server.send(200, "text/plain",
    String("ssid=") + ssid + "\n" +
    "pass=" + password);
}

void setup() {
  Serial.begin(115200);
  WiFi.begin(ssid, password);
  Serial.print("connecting");
  while (WiFi.status() != WL_CONNECTED) {                 // つながるまで待つ
    delay(500);
    Serial.print(".");
  }
  Serial.println();
  Serial.print("IP address: ");
  Serial.println(WiFi.localIP());                         // このIPをメモする

  server.on("/", handleRoot);
  server.on("/config", handleConfig);
  server.begin();
}

void loop() { server.handleClient(); }
