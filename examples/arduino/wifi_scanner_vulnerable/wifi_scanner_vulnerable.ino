// SPDX-License-Identifier: MIT
//
// ============================================================================
//  警告: これは「わざと弱点を残した」学習用スケッチです(STEP 2–3)。
//  - 自分のESP32で動かす。周りのWi-Fiを受信して一覧にするだけで、
//    どのネットワークにも接続せず、電波を使った攻撃もしない。
//  - このまま使い続けたり、製品や公開物の土台にしたりしない。
// ============================================================================
//
// 周りのWi-Fiを調べる、シリアル操作の小さな監査ツール。
// 修正版 wifi_scanner_fixed.ino と機能は同じで、違うのは問題A〜Cの部分だけ。
//
// 使い方:
//   1. Arduino IDE の「ファイル → 開く」でこのファイルを開き、→(書き込み)を押す。
//   2. シリアルモニタを開き、115200 baud、改行を「LFのみ」にする。
//   3. help と入力して Enter。
//
// 残してある弱点(STEP 4 で直す):
//   問題A  管理パスワードをソースに直接書いている                 (CERT MSC41-C)
//   問題B  受信した SSID を、そのままシリアルに出力している        (CERT STR02-C)
//   問題C  設定を表示する config コマンドに認証がない             (fail-open)

#include <WiFi.h>

// 管理パスワード                                          ← 問題A
const char* ADMIN_PASS = "hunter2hunter2";

const size_t MAX_LINE = 48;   // 1行の最大の長さ
const int MAX_APS = 30;       // 覚えておくAPの数

struct Ap {
  String ssid;
  String bssid;
  int32_t rssi;
  int32_t channel;
  wifi_auth_mode_t auth;
};
Ap aps[MAX_APS];
int apCount = 0;
bool loggedIn = false;

// ---- 共通の部品(修正版と同じ) -------------------------------------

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

// 受信だけの方法(パッシブスキャン)で周りのAPを探す。電波は送らない
void scanAps() {
  Serial.println("scanning (passive, about 5 s)...");
  int n = WiFi.scanNetworks(false, true, true, 400);  // async, hidden, passive, ms/ch
  apCount = 0;
  for (int i = 0; i < n && apCount < MAX_APS; i++) {
    aps[apCount].ssid = WiFi.SSID(i);
    aps[apCount].bssid = WiFi.BSSIDstr(i);
    aps[apCount].rssi = WiFi.RSSI(i);
    aps[apCount].channel = WiFi.channel(i);
    aps[apCount].auth = WiFi.encryptionType(i);
    apCount++;
  }
  WiFi.scanDelete();
  Serial.printf("%d access points found.\n", apCount);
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

// ---- 表示 ----------------------------------------------------------------

void printAps(int limit) {
  Serial.println("BSSID              CH  RSSI  SECURITY   SSID");
  for (int i = 0; i < apCount && i < limit; i++) {
    Serial.printf("%-17s  %2ld  %4ld  %-9s  ", aps[i].bssid.c_str(),
                  (long)aps[i].channel, (long)aps[i].rssi, authName(aps[i].auth));
    Serial.println(aps[i].ssid);                         // ← 問題B
  }
}

// ---- 設定と認証 ------------------------------------------------------------

bool checkPassword(const String& p) {
  return p == ADMIN_PASS;                                // ← 問題A
}

void showConfig() {
  // ログインしているかを確かめずに表示している              ← 問題C
  Serial.printf("admin_pass=%s\n", ADMIN_PASS);
  Serial.printf("max_aps=%d\n", MAX_APS);
}

// ---- コマンド ---------------------------------------------------------------

void printHelp() {
  Serial.println("Commands (receive-only; nothing is transmitted):");
  Serial.println("  help            this list");
  Serial.println("  scan            listen for access points (passive)");
  Serial.println("  aps [n]         list the last scan (default 20)");
  Serial.println("  status          number of APs, login state");
  Serial.println("  login <pass>    log in as admin");
  Serial.println("  logout          log out");
  Serial.println("  config          show settings (admin only)");
  Serial.println("  clear           forget the scan result");
}

void runCommand(const String& line) {
  int sp = line.indexOf(' ');
  String cmd = sp < 0 ? line : line.substring(0, sp);
  String arg = sp < 0 ? "" : line.substring(sp + 1);
  cmd.toLowerCase();
  arg.trim();

  // 入力を表示する。login のパスワードは伏せる
  Serial.print("> ");
  Serial.println(cmd == "login" ? "login ********" : line);

  if (cmd == "" ) {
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
  } else if (cmd == "status") {
    Serial.printf("aps=%d logged_in=%s\n", apCount, loggedIn ? "yes" : "no");
  } else if (cmd == "login") {
    loggedIn = checkPassword(arg);
    Serial.println(loggedIn ? "logged in." : "wrong password.");
  } else if (cmd == "logout") {
    loggedIn = false;
    Serial.println("logged out.");
  } else if (cmd == "config") {
    showConfig();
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
  WiFi.mode(WIFI_STA);   // 受信のために無線を使う。接続はしない
  Serial.println();
  Serial.println("WiFi scanner (wifi_scanner_vulnerable). Type help.");
}

void loop() {
  String line;
  if (readLine(line)) {
    line.trim();
    runCommand(line);
  }
}
