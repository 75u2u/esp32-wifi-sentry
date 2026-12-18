// SPDX-License-Identifier: MIT
//
// STEP 4 演習の解答例: vulnerable.ino の問題A〜Cを直した版。
// 直し方は一例。自分の書き方と比べて、同じことができているかを確かめる。
//
//   問題A  パスワードをソースに書かず、NVS(Preferences)に保存する   (CERT MSC41-C)
//   問題B  SSID をエスケープしてから HTML に入れる                  (CERT STR02-C)
//   問題C  /config は認証してから返す。パスワードは返さない         (CWE-287)
//
// 使い方:
//   1. 書き込んだあと、シリアルモニタ(115200 baud、改行あり)を開く。
//   2. 初回だけ、Wi-Fi の SSID・パスワードと管理パスワード(8文字以上)を入力する。
//      入力した値は NVS に保存され、次回からは聞かれない。
//   3. ブラウザで http://<IPアドレス>/config を開くと、ユーザー名とパスワードを聞かれる。
//      ユーザー名は admin、パスワードは手順2で入力した管理パスワード。
//   設定をやり直すときは、起動直後にシリアルから r を送る。

#include <WiFi.h>
#include <WebServer.h>
#include <Preferences.h>

Preferences prefs;          // NVS の読み書き(問題A)
WebServer server(80);

// シリアルから1行読む。空の行は受け付けない
String ask(const char* label) {
  String s;
  while (s.length() == 0) {
    Serial.printf("%s: ", label);
    while (!Serial.available()) delay(10);
    s = Serial.readStringUntil('\n');
    s.trim();
  }
  Serial.println();
  return s;
}

// 初回だけ値を入力して NVS に保存する(問題A)
void provisionIfNeeded() {
  if (prefs.getString("ssid", "").length() > 0 &&
      prefs.getString("admin", "").length() >= 8) {
    return;
  }
  Serial.println("== 初期設定 ==");
  prefs.putString("ssid", ask("Wi-Fi SSID"));
  prefs.putString("pass", ask("Wi-Fi password"));
  String admin = ask("Admin password (8文字以上)");
  while (admin.length() < 8) {
    Serial.println("8文字以上にする。");
    admin = ask("Admin password (8文字以上)");
  }
  prefs.putString("admin", admin);
  Serial.println("NVS に保存した。");
}

// HTML で特別な意味を持つ文字を置き換える(問題B)
String escapeHtml(const String& s) {
  String out;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    switch (c) {
      case '<':  out += "&lt;";   break;
      case '>':  out += "&gt;";   break;
      case '&':  out += "&amp;";  break;
      case '"':  out += "&quot;"; break;
      case '\'': out += "&#39;";  break;
      default:   out += c;        break;
    }
  }
  return out;
}

// 管理パスワードが未設定なら、すべて拒否する(問題C、fail-closed)
bool requireAuth() {
  String admin = prefs.getString("admin", "");
  if (admin.length() < 8 || !server.authenticate("admin", admin.c_str())) {
    server.requestAuthentication();   // 401 を返して、ログインを求める
    return false;
  }
  return true;
}

// "/" : 周囲のWi-Fiを探して一覧を返す
void handleRoot() {
  String html = "<h1>Scanner</h1>";
  int n = WiFi.scanNetworks();
  for (int i = 0; i < n; i++)
    html += escapeHtml(WiFi.SSID(i)) + "<br>";          // 問題B を直した
  server.send(200, "text/html", html);
}

// "/config" : 認証できた人にだけ、SSID を返す
void handleConfig() {
  if (!requireAuth()) return;                          // 問題C を直した
  server.send(200, "text/plain",
    String("ssid=") + prefs.getString("ssid", ""));    // パスワードは返さない
}

void setup() {
  Serial.begin(115200);
  delay(500);
  prefs.begin("lab", false);

  // 起動直後の2秒間に r が届いたら、設定を消してやり直す
  Serial.println("設定をやり直すときは r を送る(2秒)");
  unsigned long start = millis();
  while (millis() - start < 2000) {
    if (Serial.available() && Serial.read() == 'r') {
      prefs.clear();
      Serial.println("設定を消した。");
      break;
    }
    delay(10);
  }
  provisionIfNeeded();

  WiFi.begin(prefs.getString("ssid", "").c_str(),
             prefs.getString("pass", "").c_str());     // 問題A を直した
  Serial.print("connecting");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println();
  Serial.print("IP address: ");
  Serial.println(WiFi.localIP());

  server.on("/", handleRoot);
  server.on("/config", handleConfig);
  server.begin();
}

void loop() { server.handleClient(); }
