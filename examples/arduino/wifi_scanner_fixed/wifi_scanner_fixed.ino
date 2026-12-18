// SPDX-License-Identifier: MIT
//
// STEP 4 の解答例: wifi_scanner_vulnerable.ino の問題A〜Cを直した修正版。
// 機能は脆弱版と同じで、違うのは問題A〜Cの部分だけ。直し方は一例。
//
//   問題A  SSID の配列を 32文字+終端 の大きさにし、大きさを超えずにコピーする (CERT STR31-C)
//   問題B  SSID の制御文字を置き換えてからシリアルに出力する                 (CERT STR02-C)
//   問題C  ap コマンドの番号を、数字だけか・範囲内かを確かめてから使う       (CERT ARR30-C)
//
// 使い方:
//   1. Arduino IDE の「ファイル → 開く」でこのファイルを開き、→(書き込み)を押す。
//   2. シリアルモニタを開き、115200 baud、改行を「LFのみ」にする。
//   3. help と入力して Enter。

#include <WiFi.h>
#include <stdio.h>

const size_t MAX_LINE = 48;  // 1行の最大の長さ
const int MAX_APS = 30;      // 覚えておくAPの数

struct Ap {
  char ssid[33];  // SSID は最大32バイト。終端の '\0' の分も取る      (問題A)
  int32_t rssi;
  int32_t channel;
  wifi_auth_mode_t auth;
  char bssid[18];
};
Ap aps[MAX_APS];
int apCount = 0;

// ---- 共通の部品(脆弱版と同じ) -------------------------------------

const char* authName(wifi_auth_mode_t a) {
  switch (a) {
    case WIFI_AUTH_OPEN:          return "OPEN";
    case WIFI_AUTH_WEP:           return "WEP";
    case WIFI_AUTH_WPA_PSK:       return "WPA";
    case WIFI_AUTH_WPA2_PSK:      return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:  return "WPA/WPA2";
    case WIFI_AUTH_WPA3_PSK:      return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3";
    default:                      return "OTHER";
  }
}

// シリアルから1行読む。長すぎる行は丸ごと捨てる
bool readLine(String& line) {
  static String buf;
  static bool tooLong = false;
  while (Serial.available() > 0) {
    char c = (char)Serial.read();
    if (c == '\r') continue;
    if (c == '\n') {
      bool ok = !tooLong;
      line = buf;
      buf = "";
      tooLong = false;
      if (!ok) Serial.println("line too long; ignored.");
      return ok;
    }
    if (buf.length() >= MAX_LINE) {
      tooLong = true;
    } else {
      buf += c;
    }
  }
  return false;
}

// 配列の大きさを超えずにコピーする。長すぎる分は切り捨てる(問題A)
void copyText(char* dst, size_t size, const char* src) {
  snprintf(dst, size, "%s", src);
}

// ---- スキャン ----------------------------------------------------------------

// 受信だけの方法(パッシブスキャン)で周りのAPを探す。電波は送らない
void scanAps() {
  Serial.println("scanning (passive, about 5 s)...");
  int n = WiFi.scanNetworks(false, true, true, 400);  // async, hidden, passive, ms/ch
  apCount = 0;
  for (int i = 0; i < n && apCount < MAX_APS; i++) {
    Ap& a = aps[apCount];
    copyText(a.bssid, sizeof(a.bssid), WiFi.BSSIDstr(i).c_str());
    a.rssi = WiFi.RSSI(i);
    a.channel = WiFi.channel(i);
    a.auth = WiFi.encryptionType(i);
    copyText(a.ssid, sizeof(a.ssid), WiFi.SSID(i).c_str());  // 問題A
    apCount++;
  }
  WiFi.scanDelete();
  Serial.printf("%d access points found.\n", apCount);
}

// ---- 表示 ----------------------------------------------------------------

// 表示できない文字(制御文字)を「.」に置き換えて出力する(問題B)
void printSsid(const char* ssid) {
  String out;
  for (size_t i = 0; ssid[i] != '\0'; i++) {
    unsigned char c = (unsigned char)ssid[i];  // 日本語(UTF-8)のバイトはそのまま残す
    out += (c < 0x20 || c == 0x7F) ? '.' : (char)c;
  }
  Serial.println(out);
}

void printAps(int limit) {
  Serial.println("NO  BSSID              CH  RSSI  SECURITY   SSID");
  for (int i = 0; i < apCount && i < limit; i++) {
    Serial.printf("%2d  %-17s  %2ld  %4ld  %-9s  ", i, aps[i].bssid,
                  (long)aps[i].channel, (long)aps[i].rssi, authName(aps[i].auth));
    printSsid(aps[i].ssid);
  }
}

// 1台のAPの詳しい情報を表示する
void printAp(long no) {
  if (no < 0 || no >= apCount) {                       // 問題C
    Serial.println("no such access point. run scan, then use the NO column.");
    return;
  }
  Ap& a = aps[no];
  Serial.printf("bssid=%s\nchannel=%ld\nrssi=%ld dBm\nsecurity=%s\nssid=", a.bssid,
                (long)a.channel, (long)a.rssi, authName(a.auth));
  printSsid(a.ssid);
}

// 1〜2桁の数字だけでできているか(問題C)
bool isNumber(const String& s) {
  if (s.length() == 0 || s.length() > 2) return false;
  for (size_t i = 0; i < s.length(); i++) {
    if (s[i] < '0' || s[i] > '9') return false;
  }
  return true;
}

// ---- コマンド ---------------------------------------------------------------

void printHelp() {
  Serial.println("Commands (receive-only; nothing is transmitted):");
  Serial.println("  help            this list");
  Serial.println("  scan            listen for access points (passive)");
  Serial.println("  aps [n]         list the last scan (default 20)");
  Serial.println("  ap <no>         details of one access point (NO column)");
  Serial.println("  status          number of access points");
  Serial.println("  clear           forget the scan result");
}

void runCommand(const String& line) {
  int sp = line.indexOf(' ');
  String cmd = sp < 0 ? line : line.substring(0, sp);
  String arg = sp < 0 ? "" : line.substring(sp + 1);
  cmd.toLowerCase();
  arg.trim();

  Serial.print("> ");
  Serial.println(line);

  if (cmd == "") {
    return;
  } else if (cmd == "help") {
    printHelp();
  } else if (cmd == "scan") {
    scanAps();
    printAps(20);
  } else if (cmd == "aps") {
    long n = arg.length() > 0 ? arg.toInt() : 20;
    if (n < 1 || n > MAX_APS) {
      Serial.printf("n must be 1-%d.\n", MAX_APS);
      return;
    }
    printAps((int)n);
  } else if (cmd == "ap") {
    if (!isNumber(arg)) {                              // 問題C
      Serial.println("usage: ap <no>");
      return;
    }
    printAp(arg.toInt());
  } else if (cmd == "status") {
    Serial.printf("aps=%d\n", apCount);
  } else if (cmd == "clear") {
    apCount = 0;
    Serial.println("cleared.");
  } else {
    Serial.println("unknown command. type help.");
  }
}

void setup() {
  Serial.begin(115200);
  delay(500);
  WiFi.mode(WIFI_STA);  // 受信のために無線を使う。接続はしない
  Serial.println();
  Serial.println("WiFi scanner (wifi_scanner_fixed). Type help.");
}

void loop() {
  String line;
  if (readLine(line)) {
    line.trim();
    runCommand(line);
  }
}
