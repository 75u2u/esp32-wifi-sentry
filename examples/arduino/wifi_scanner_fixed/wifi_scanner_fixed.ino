// SPDX-License-Identifier: MIT
//
// STEP 4 の解答例: wifi_scanner_vulnerable.ino の問題A〜Cを直した修正版。
// 機能は脆弱版と同じで、違うのは問題A〜Cの部分だけ。直し方は一例。
//
//   問題A  管理パスワードをソースに書かず、NVS(Preferences)に保存する  (CERT MSC41-C)
//   問題B  SSID の制御文字を置き換えてからシリアルに出力する          (CERT STR02-C)
//   問題C  config はログインしてから表示する。パスワードは表示しない  (CWE-287)
//
// 使い方:
//   1. 書き込んだあと、シリアルモニタ(115200 baud、改行は「LFのみ」)を開く。
//   2. 初回だけ、管理パスワード(8文字以上)を入力する。NVS に保存され、
//      次からは聞かれない。やり直すときは、Arduino IDE の
//      「ツール → Erase All Flash Before Sketch Upload」を Enabled にして書き込む。
//   3. help と入力して Enter。

#include <WiFi.h>
#include <Preferences.h>

Preferences prefs;   // NVS の読み書き。名前空間 "lab"(問題A)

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

// 表示できない文字(制御文字)を「.」に置き換える(問題B)
String printable(const String& s) {
  String out;
  for (size_t i = 0; i < s.length(); i++) {
    unsigned char c = (unsigned char)s[i];   // 日本語(UTF-8)のバイトはそのまま残す
    out += (c < 0x20 || c == 0x7F) ? '.' : (char)c;
  }
  return out;
}

void printAps(int limit) {
  Serial.println("BSSID              CH  RSSI  SECURITY   SSID");
  for (int i = 0; i < apCount && i < limit; i++) {
    Serial.printf("%-17s  %2ld  %4ld  %-9s  ", aps[i].bssid.c_str(),
                  (long)aps[i].channel, (long)aps[i].rssi, authName(aps[i].auth));
    Serial.println(printable(aps[i].ssid));              // 問題B
  }
}

// ---- 設定と認証 ------------------------------------------------------------

// パスワードが未設定なら、だれもログインできない(問題C、fail-closed)
bool checkPassword(const String& p) {
  String saved = prefs.getString("admin", "");           // 問題A
  return saved.length() >= 8 && p == saved;
}

void showConfig() {
  if (!loggedIn) {                                       // 問題C
    Serial.println("login required.");
    return;
  }
  // パスワードそのものは表示しない
  bool set = prefs.getString("admin", "").length() >= 8;
  Serial.printf("admin_pass=%s\n", set ? "(set)" : "(not set)");
  Serial.printf("max_aps=%d\n", MAX_APS);
}

// シリアルから1行読む(初期設定用)。空の行は受け付けない
String ask(const char* label) {
  String s;
  while (s.length() == 0) {
    Serial.printf("%s: ", label);
    while (!readLine(s)) delay(10);
    s.trim();
  }
  Serial.println("********");
  return s;
}

// 初回だけ管理パスワードを入力して NVS に保存する(問題A)
void provisionIfNeeded() {
  if (prefs.getString("admin", "").length() >= 8) return;
  String p = ask("Set admin password (min 8 chars)");
  while (p.length() < 8) {
    Serial.println("too short.");
    p = ask("Set admin password (min 8 chars)");
  }
  prefs.putString("admin", p);
  Serial.println("saved to NVS.");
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
  prefs.begin("lab", false);
  Serial.println();
  provisionIfNeeded();
  Serial.println("WiFi scanner (wifi_scanner_fixed). Type help.");
}

void loop() {
  String line;
  if (readLine(line)) {
    line.trim();
    runCommand(line);
  }
}
